package agent

import "testing"

func TestTaskProxyAddr(t *testing.T) {
	cases := []struct {
		name, addr, ca string
		task           int64
		want           string
	}{
		{"recording proxy is tagged", "http://127.0.0.1:8788", "/ca.pem", 70, "http://task-70:x@127.0.0.1:8788"},
		{"plain egress proxy is left alone", "http://egress:3128", "", 70, "http://egress:3128"},
		{"no proxy", "", "/ca.pem", 70, ""},
		{"no task", "http://127.0.0.1:8788", "/ca.pem", 0, "http://127.0.0.1:8788"},
		{"unparseable address is left alone", "127.0.0.1:8788", "/ca.pem", 70, "127.0.0.1:8788"},
	}
	for _, c := range cases {
		if got := taskProxyAddr(c.addr, c.ca, c.task); got != c.want {
			t.Errorf("%s: taskProxyAddr(%q, %q, %d) = %q, want %q", c.name, c.addr, c.ca, c.task, got, c.want)
		}
	}
}
