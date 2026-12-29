package traffic

import (
	"database/sql"
	"encoding/base64"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	_ "modernc.org/sqlite"
)

// addrConn is a net.Conn stub that only answers RemoteAddr, which is all the
// task lookup reads from a flow's client connection.
type addrConn struct {
	net.Conn
	addr net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.addr }

func clientConn(t *testing.T, hostport string) *mproxy.ClientConn {
	t.Helper()
	addr, err := net.ResolveTCPAddr("tcp", hostport)
	if err != nil {
		t.Fatal(err)
	}
	return &mproxy.ClientConn{Conn: addrConn{addr: addr}}
}

func withClient(c *mproxy.ClientConn) flowOpt {
	return func(f *mproxy.Flow) { f.ConnContext = &mproxy.ConnContext{ClientConn: c} }
}

func basicAuth(user string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":x"))
}

func authorize(t *testing.T, tr *Traffic, remoteAddr, proxyAuth string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodConnect, "http://target.example:443", nil)
	req.RemoteAddr = remoteAddr
	if proxyAuth != "" {
		req.Header.Set("Proxy-Authorization", proxyAuth)
	}
	ok, err := tr.authProxy(nil, req)
	if !ok || err != nil {
		t.Fatalf("authProxy must never block: ok=%v err=%v", ok, err)
	}
}

func recordedTaskID(t *testing.T, tr *Traffic, path string) int64 {
	t.Helper()
	var id int64
	if err := tr.DB().QueryRow(`SELECT task_id FROM exchanges WHERE url LIKE ?`, "%"+path).Scan(&id); err != nil {
		t.Fatalf("read task_id for %s: %v", path, err)
	}
	return id
}

func TestParseTaskAuth(t *testing.T) {
	cases := []struct {
		name   string
		header string
		want   int64
		ok     bool
	}{
		{"tagged", basicAuth("task-70"), 70, true},
		{"missing", "", 0, false},
		{"not basic", "Bearer abc", 0, false},
		{"bad base64", "Basic !!!", 0, false},
		{"other user", basicAuth("alice"), 0, false},
		{"non numeric", basicAuth("task-abc"), 0, false},
		{"zero", basicAuth("task-0"), 0, false},
		{"negative", basicAuth("task--3"), 0, false},
	}
	for _, c := range cases {
		got, ok := parseTaskAuth(c.header)
		if got != c.want || ok != c.ok {
			t.Errorf("%s: parseTaskAuth(%q) = %d,%v want %d,%v", c.name, c.header, got, ok, c.want, c.ok)
		}
	}
}

func TestRecordStoresTaskIDOfTaggedClient(t *testing.T) {
	tr, _ := openTraffic(t)
	authorize(t, tr, "10.0.0.5:4242", basicAuth("task-70"))

	tr.record(newFlow("target.example", "POST", "/tagged", []byte(`{}`), []byte(`{"id":1}`),
		withClient(clientConn(t, "10.0.0.5:4242"))))
	tr.record(newFlow("target.example", "POST", "/untagged", nil, nil,
		withClient(clientConn(t, "10.0.0.6:5555"))))
	tr.record(newFlow("target.example", "GET", "/no-conn", nil, nil))

	if got := recordedTaskID(t, tr, "/tagged"); got != 70 {
		t.Errorf("tagged exchange task_id = %d, want 70", got)
	}
	if got := recordedTaskID(t, tr, "/untagged"); got != 0 {
		t.Errorf("untagged exchange task_id = %d, want 0", got)
	}
	if got := recordedTaskID(t, tr, "/no-conn"); got != 0 {
		t.Errorf("flow without a connection task_id = %d, want 0", got)
	}
}

func TestClientDisconnectedForgetsTask(t *testing.T) {
	tr, _ := openTraffic(t)
	authorize(t, tr, "10.0.0.7:7000", basicAuth("task-71"))
	c := clientConn(t, "10.0.0.7:7000")
	(&sink{t: tr}).ClientDisconnected(c)

	tr.record(newFlow("target.example", "POST", "/after-close", nil, nil, withClient(c)))
	if got := recordedTaskID(t, tr, "/after-close"); got != 0 {
		t.Errorf("task_id after disconnect = %d, want 0", got)
	}
}

func TestPageFiltersByTask(t *testing.T) {
	tr, _ := openTraffic(t)
	authorize(t, tr, "10.0.0.8:1", basicAuth("task-70"))
	authorize(t, tr, "10.0.0.9:1", basicAuth("task-71"))
	tr.record(newFlow("target.example", "POST", "/a", nil, nil, withClient(clientConn(t, "10.0.0.8:1"))))
	tr.record(newFlow("target.example", "POST", "/b", nil, nil, withClient(clientConn(t, "10.0.0.9:1"))))

	rows, total, err := tr.Page(PageQuery{Task: 70, RespMin: -1, RespMax: -1}, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 || len(rows) != 1 || rows[0].TaskID != 70 {
		t.Fatalf("Page(task=70) = total %d rows %+v, want one row of task 70", total, rows)
	}
}

func TestRequestheadersTagsAndStripsProxyAuth(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.tagHeader = "X-Airis-Pentest-Scan"
	authorize(t, tr, "10.0.0.10:1", basicAuth("task-72"))
	f := newFlow("target.example", "POST", "/x", nil, nil, withClient(clientConn(t, "10.0.0.10:1")))
	f.Request.Header.Set("Proxy-Authorization", basicAuth("task-72"))

	(&sink{t: tr}).Requestheaders(f)

	if got := f.Request.Header.Get("X-Airis-Pentest-Scan"); got != "72" {
		t.Errorf("tag header = %q, want 72", got)
	}
	if got := f.Request.Header.Get("Proxy-Authorization"); got != "" {
		t.Errorf("Proxy-Authorization must not reach the target, got %q", got)
	}
}

func TestRequestheadersWithoutTagHeaderOnlyStrips(t *testing.T) {
	tr, _ := openTraffic(t)
	authorize(t, tr, "10.0.0.11:1", basicAuth("task-73"))
	f := newFlow("target.example", "POST", "/y", nil, nil, withClient(clientConn(t, "10.0.0.11:1")))
	f.Request.Header.Set("Proxy-Authorization", basicAuth("task-73"))

	(&sink{t: tr}).Requestheaders(f)

	if len(f.Request.Header.Values("X-Airis-Pentest-Scan")) != 0 {
		t.Errorf("no tag header expected when tagHeader is unset")
	}
	if f.Request.Header.Get("Proxy-Authorization") != "" {
		t.Errorf("Proxy-Authorization must be stripped")
	}
}

func TestOpenAddsTaskIDColumnToOldIndex(t *testing.T) {
	dir := t.TempDir()
	idx := filepath.Join(dir, "_index")
	if err := os.MkdirAll(idx, 0o755); err != nil {
		t.Fatal(err)
	}
	old, err := sql.Open("sqlite", filepath.Join(idx, "index.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(`CREATE TABLE exchanges (id TEXT PRIMARY KEY, ts INTEGER, host TEXT, method TEXT,
url_template TEXT, url TEXT, status INTEGER, content_type TEXT, req_len INTEGER, resp_len INTEGER, path TEXT);
INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES('1-0001',1,'h','GET','/','http://h/',200,'',0,0,'')`); err != nil {
		t.Fatal(err)
	}
	old.Close()

	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	var task int64
	if err := tr.DB().QueryRow(`SELECT task_id FROM exchanges WHERE id='1-0001'`).Scan(&task); err != nil {
		t.Fatalf("old row should gain task_id: %v", err)
	}
	if task != 0 {
		t.Errorf("old row task_id = %d, want 0", task)
	}
}
