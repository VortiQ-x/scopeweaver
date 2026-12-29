package traffic

import (
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// TaskUserPrefix is the proxy-credential username a worker uses to tag its
// traffic with its task id ("task-<id>"); the password is ignored.
const TaskUserPrefix = "task-"

// tagHeaderEnv names the header added to tagged requests so target owners can
// spot scanner traffic in their own logs. Empty (default) adds nothing.
const tagHeaderEnv = "SCOPEWEAVER_TRAFFIC_TAG_HEADER"

// parseTaskAuth reads the task id from a "Basic base64(task-<id>:...)" value.
func parseTaskAuth(header string) (int64, bool) {
	enc, ok := strings.CutPrefix(header, "Basic ")
	if !ok {
		return 0, false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return 0, false
	}
	user, _, _ := strings.Cut(string(raw), ":")
	idText, ok := strings.CutPrefix(user, TaskUserPrefix)
	if !ok {
		return 0, false
	}
	id, err := strconv.ParseInt(idText, 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}

// authProxy never blocks: it only remembers which task opened the client
// connection, so every exchange on it can be attributed in record().
func (t *Traffic) authProxy(_ http.ResponseWriter, req *http.Request) (bool, error) {
	if id, ok := parseTaskAuth(req.Header.Get("Proxy-Authorization")); ok {
		t.taskByClient.Store(req.RemoteAddr, id)
	}
	return true, nil
}

// taskOf returns the task that opened the flow's client connection, or 0.
func (t *Traffic) taskOf(f *mproxy.Flow) int64 {
	if f == nil || f.ConnContext == nil || f.ConnContext.ClientConn == nil || f.ConnContext.ClientConn.Conn == nil {
		return 0
	}
	if id, ok := t.taskByClient.Load(f.ConnContext.ClientConn.Conn.RemoteAddr().String()); ok {
		return id.(int64)
	}
	return 0
}

// Requestheaders strips the task credential before the request leaves the
// proxy and, when configured, marks tagged requests for the target's logs.
func (s *sink) Requestheaders(f *mproxy.Flow) {
	if f.Request == nil {
		return
	}
	f.Request.Header.Del("Proxy-Authorization")
	if s.t.tagHeader == "" {
		return
	}
	if id := s.t.taskOf(f); id > 0 {
		f.Request.Header.Set(s.t.tagHeader, strconv.FormatInt(id, 10))
	}
}

// ClientDisconnected drops the connection's task so a reused client port is
// never attributed to a finished task.
func (s *sink) ClientDisconnected(c *mproxy.ClientConn) {
	if c != nil && c.Conn != nil {
		s.t.taskByClient.Delete(c.Conn.RemoteAddr().String())
	}
}
