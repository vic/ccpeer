package peer

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	maxEntryBytes = 64 << 10
	MaxFrameBytes = 1 << 20
	MaxSunPath    = 107
	SendTimeout   = 5 * time.Second
	udsPrefix     = "uds:"
	closeTag      = "</cross-session-message>"
	closePrefix   = "</cross-session-message"
)

var (
	nameRE    = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	entryFile = regexp.MustCompile(`^\d+\.json$`)
	fromRE    = regexp.MustCompile(`^[A-Za-z0-9%:_/.-]+$`)
	plainRE   = regexp.MustCompile(`[A-Za-z0-9:_/.\-]`)
	wrapRE    = regexp.MustCompile(`(?s)^<cross-session-message from="([^"]*)"(?: hop-chain="([^"]*)")? from-name="([^"]*)" from-mode="([^"]*)">\n(.*)\n</cross-session-message>$`)
)

// Mode is the sender permission class in <cross-session-message from-mode="...">.
type Mode uint8

const (
	ModeBypass Mode = iota
	ModePrompting
)

func ParseMode(s string) (Mode, error) {
	switch s {
	case "bypass":
		return ModeBypass, nil
	case "prompting":
		return ModePrompting, nil
	default:
		return 0, fmt.Errorf("invalid mode %q (want bypass or prompting)", s)
	}
}

func (m Mode) String() string {
	if m == ModePrompting {
		return "prompting"
	}
	return "bypass"
}

func ValidatePeerName(name string) error {
	if name == "" || !nameRE.MatchString(name) {
		return fmt.Errorf("invalid peer name %q (allowed: [A-Za-z0-9._-])", name)
	}
	return nil
}

func EncAddr(sockPath string) (string, error) {
	if !utf8.ValidString(sockPath) || !filepath.IsAbs(sockPath) || filepath.Clean(sockPath) != sockPath || !strings.HasSuffix(sockPath, ".sock") {
		return "", fmt.Errorf("invalid socket path %q", sockPath)
	}
	var b strings.Builder
	b.WriteString(udsPrefix)
	for i := 0; i < len(sockPath); i++ {
		if plainRE.MatchString(sockPath[i : i+1]) {
			b.WriteByte(sockPath[i])
		} else {
			fmt.Fprintf(&b, "%%%02X", sockPath[i])
		}
	}
	return b.String(), nil
}

func ParseUdsAddr(s string) (string, error) {
	if !strings.HasPrefix(s, udsPrefix) || len(s) == len(udsPrefix) {
		return "", fmt.Errorf("invalid uds address %q", s)
	}
	if !fromRE.MatchString(s) {
		return "", fmt.Errorf("disallowed characters in uds address %q", s)
	}
	p, err := url.PathUnescape(strings.TrimPrefix(s, udsPrefix))
	if err != nil {
		return "", err
	}
	if !utf8.ValidString(p) || !filepath.IsAbs(p) || filepath.Clean(p) != p || !strings.HasSuffix(p, ".sock") {
		return "", fmt.Errorf("invalid decoded socket path %q", p)
	}
	return p, nil
}

func UUIDv4() (string, error) {
	var u [16]byte
	if _, err := rand.Read(u[:]); err != nil {
		return "", err
	}
	u[6] = (u[6] & 0x0f) | 0x40
	u[8] = (u[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16]), nil
}

type WireFrame struct {
	MsgV     int         `json:"msgV"`
	MsgID    string      `json:"msg_id"`
	Type     string      `json:"type"`
	Message  WireMessage `json:"message"`
	Priority string      `json:"priority"`
	From     string      `json:"from"`
}

type WireMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// BuildFrame builds one newline-terminated msgV:1 peer frame.
func BuildFrame(fromSock, fromName string, mode Mode, body string) ([]byte, string, error) {
	if err := ValidatePeerName(fromName); err != nil {
		return nil, "", err
	}
	if body == "" {
		return nil, "", errors.New("empty message body")
	}
	if strings.Contains(strings.ToLower(body), closePrefix) {
		return nil, "", errors.New("body must not contain </cross-session-message")
	}
	fromAddr, err := EncAddr(fromSock)
	if err != nil {
		return nil, "", err
	}
	msgID, err := UUIDv4()
	if err != nil {
		return nil, "", err
	}
	content := fmt.Sprintf("<cross-session-message from=%q from-name=%q from-mode=%q>\n%s\n%s",
		fromAddr, fromName, mode.String(), body, closeTag)
	f := WireFrame{
		MsgV:     1,
		MsgID:    msgID,
		Type:     "user",
		Message:  WireMessage{Role: "user", Content: content},
		Priority: "next",
		From:     fromAddr,
	}
	b, err := json.Marshal(f)
	if err != nil {
		return nil, "", err
	}
	return append(b, '\n'), msgID, nil
}

// InboxRecord is one persisted received message in the peer's inbox jsonl.
type InboxRecord struct {
	Seq        int64  `json:"seq"`
	ReceivedAt int64  `json:"receivedAt"`
	PeerPID    int    `json:"peerPid"`
	MsgID      string `json:"msgId"`
	From       string `json:"from"`
	FromName   string `json:"fromName"`
	Mode       string `json:"mode"`
	Body       string `json:"body"`
	Wrapped    bool   `json:"wrapped"`
}

// ParseInbound validates a received msgV:1 frame and unwraps <cross-session-message> when present.
func ParseInbound(line []byte, peerPID int) (InboxRecord, error) {
	line = bytes.TrimSuffix(line, []byte("\n"))
	line = bytes.TrimSuffix(line, []byte("\r"))
	if len(line) == 0 {
		return InboxRecord{}, errors.New("empty frame")
	}
	if bytes.IndexByte(line, '\n') >= 0 {
		return InboxRecord{}, errors.New("multiline frame")
	}
	var env WireFrame
	if err := json.Unmarshal(line, &env); err != nil {
		return InboxRecord{}, fmt.Errorf("json decode: %w", err)
	}
	if env.MsgV != 1 {
		return InboxRecord{}, fmt.Errorf("unsupported msgV %d", env.MsgV)
	}
	if env.Type != "user" {
		return InboxRecord{}, fmt.Errorf("unsupported frame type %q", env.Type)
	}
	if _, err := ParseUdsAddr(env.From); err != nil {
		return InboxRecord{}, err
	}
	rec := InboxRecord{
		ReceivedAt: time.Now().UnixMilli(),
		PeerPID:    peerPID,
		MsgID:      env.MsgID,
		From:       env.From,
		Body:       env.Message.Content,
	}
	if m := wrapRE.FindStringSubmatch(env.Message.Content); m != nil {
		if m[1] != env.From {
			return InboxRecord{}, fmt.Errorf("wrapper from %q != envelope from %q", m[1], env.From)
		}
		if _, err := ParseMode(m[4]); err != nil {
			return InboxRecord{}, err
		}
		rec.FromName = m[3]
		rec.Mode = m[4]
		rec.Body = m[5]
		rec.Wrapped = true
	}
	return rec, nil
}

// SessionEntry models ~/.claude/sessions/<pid>.json.
type SessionEntry struct {
	PID                 int      `json:"pid"`
	SessionID           string   `json:"sessionId"`
	Cwd                 string   `json:"cwd"`
	StartedAt           int64    `json:"startedAt,omitempty"`
	UpdatedAt           int64    `json:"updatedAt,omitempty"`
	StatusUpdatedAt     int64    `json:"statusUpdatedAt,omitempty"`
	ProcStart           string   `json:"procStart"`
	Version             string   `json:"version,omitempty"`
	PeerProtocol        int      `json:"peerProtocol"`
	PeerFeatures        []string `json:"peerFeatures"`
	Kind                string   `json:"kind"`
	Entrypoint          string   `json:"entrypoint,omitempty"`
	PIDDomain           string   `json:"pidDomain"`
	MessagingSocketPath string   `json:"messagingSocketPath"`
	Name                string   `json:"name"`
	NameSource          string   `json:"nameSource,omitempty"`
	NameSince           int64    `json:"nameSince,omitempty"`
	Status              string   `json:"status"`
}

func ProcStart(procRoot string, pid int) (string, error) {
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return "", err
	}
	idx := bytes.LastIndexByte(b, ')')
	if idx < 0 || idx+2 >= len(b) {
		return "", fmt.Errorf("malformed /proc/%d/stat", pid)
	}
	fields := strings.Fields(string(b[idx+2:]))
	if len(fields) < 20 {
		return "", fmt.Errorf("short /proc/%d/stat (%d fields)", pid, len(fields))
	}
	return fields[19], nil
}

func IsAlive(procRoot string, e SessionEntry) bool {
	if e.PID <= 0 || e.ProcStart == "" {
		return false
	}
	if err := syscall.Kill(e.PID, 0); err != nil && !errors.Is(err, syscall.EPERM) {
		return false
	}
	got, err := ProcStart(procRoot, e.PID)
	return err == nil && got == e.ProcStart
}

func readRegularFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxEntryBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxEntryBytes {
		return nil, errors.New("entry exceeds 64 KiB")
	}
	return b, nil
}

// ScanSessions reads live ~/.claude/sessions/<pid>.json entries (never touches *.key).
func ScanSessions(sessDir, procRoot string) ([]SessionEntry, error) {
	des, err := os.ReadDir(sessDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []SessionEntry
	for _, de := range des {
		name := de.Name()
		if !entryFile.MatchString(name) {
			continue
		}
		b, err := readRegularFile(filepath.Join(sessDir, name))
		if err != nil {
			continue
		}
		var e SessionEntry
		if err := json.Unmarshal(b, &e); err != nil {
			continue
		}
		if e.PID <= 0 || strconv.Itoa(e.PID)+".json" != name || e.MessagingSocketPath == "" {
			continue
		}
		if IsAlive(procRoot, e) {
			out = append(out, e)
		}
	}
	slices.SortFunc(out, func(a, b SessionEntry) int { return a.PID - b.PID })
	return out, nil
}

// PeerCred reads SO_PEERCRED uid and pid from an accepted UnixConn.
func PeerCred(c *net.UnixConn) (pid, uid int, err error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var ucred *syscall.Ucred
	var gerr error
	if err := rc.Control(func(fd uintptr) {
		ucred, gerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, 0, err
	}
	if gerr != nil {
		return 0, 0, gerr
	}
	return int(ucred.Pid), int(ucred.Uid), nil
}

func SendUnixLine(sockPath string, line []byte) error {
	c, err := net.DialTimeout("unix", sockPath, SendTimeout)
	if err != nil {
		return fmt.Errorf("dial %s: %w", sockPath, err)
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(SendTimeout)); err != nil {
		return err
	}
	if _, err := c.Write(line); err != nil {
		return fmt.Errorf("write %s: %w", sockPath, err)
	}
	return nil
}

func ClearStaleSocket(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode().Type() != fs.ModeSocket {
		return fmt.Errorf("%s exists and is not a socket", path)
	}
	c, err := net.DialTimeout("unix", path, time.Second)
	if err == nil {
		c.Close()
		return fmt.Errorf("socket %s already active", path)
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("probe %s: %w", path, err)
	}
	return os.Remove(path)
}

func WriteEntryAtomic(sessDir string, e SessionEntry) (string, error) {
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		return "", err
	}
	b, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	finalPath := filepath.Join(sessDir, strconv.Itoa(e.PID)+".json")
	f, err := os.CreateTemp(sessDir, fmt.Sprintf(".%d.json.*.tmp", e.PID))
	if err != nil {
		return "", err
	}
	tmpPath := f.Name()
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmpPath)
		return "", err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		os.Remove(tmpPath)
		return "", err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmpPath)
		return "", err
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		os.Remove(tmpPath)
		return "", err
	}
	return finalPath, nil
}

func ReadInbox(path string) ([]InboxRecord, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var recs []InboxRecord
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), MaxFrameBytes+64<<10)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var r InboxRecord
		if err := json.Unmarshal(line, &r); err != nil {
			continue
		}
		recs = append(recs, r)
	}
	return recs, sc.Err()
}

// WaitInboxRecord blocks via Linux inotify (zero polling) until a record with Seq > afterSeq
// (and optional matching fromFilter) appears in inboxPath, or timeout expires.
func WaitInboxRecord(inboxPath string, afterSeq int64, fromFilter string, timeout time.Duration) (InboxRecord, bool, error) {
	findNext := func() (InboxRecord, bool, error) {
		recs, err := ReadInbox(inboxPath)
		if err != nil {
			return InboxRecord{}, false, err
		}
		for _, r := range recs {
			if r.Seq > afterSeq && (fromFilter == "" || r.FromName == fromFilter) {
				return r, true, nil
			}
		}
		return InboxRecord{}, false, nil
	}
	if r, ok, err := findNext(); err != nil || ok {
		return r, ok, err
	}

	ifd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return InboxRecord{}, false, fmt.Errorf("inotify_init1: %w", err)
	}
	defer syscall.Close(ifd)

	dir := filepath.Dir(inboxPath)
	base := filepath.Base(inboxPath)
	if _, err := syscall.InotifyAddWatch(ifd, dir, syscall.IN_MODIFY|syscall.IN_MOVED_TO|syscall.IN_CREATE); err != nil {
		return InboxRecord{}, false, fmt.Errorf("inotify_add_watch(%s): %w", dir, err)
	}

	// Re-check after watch registration so no write between initial scan and watch is missed.
	if r, ok, err := findNext(); err != nil || ok {
		return r, ok, err
	}

	deadline := time.Now().Add(timeout)
	buf := make([]byte, 4096)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return InboxRecord{}, false, nil
		}
		ready, err := waitReadable(ifd, rem)
		if err != nil {
			return InboxRecord{}, false, err
		}
		if !ready {
			return InboxRecord{}, false, nil
		}
		for {
			n, rerr := syscall.Read(ifd, buf)
			if n <= 0 {
				if errors.Is(rerr, syscall.EAGAIN) || errors.Is(rerr, syscall.EINTR) {
					break
				}
				if rerr != nil {
					return InboxRecord{}, false, rerr
				}
				break
			}
		}
		_ = base
		if r, ok, err := findNext(); err != nil || ok {
			return r, ok, err
		}
	}
}

func waitReadable(fd int, d time.Duration) (bool, error) {
	if fd < 0 || fd >= 1024 {
		return false, fmt.Errorf("fd %d out of select range", fd)
	}
	var rfds syscall.FdSet
	rfds.Bits[fd/64] |= 1 << (uint(fd) % 64)
	tv := syscall.NsecToTimeval(d.Nanoseconds())
	n, err := syscall.Select(fd+1, &rfds, nil, nil, &tv)
	if errors.Is(err, syscall.EINTR) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return n > 0, nil
}
