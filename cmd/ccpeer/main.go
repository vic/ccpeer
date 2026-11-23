package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"ccpeer/internal/peer"
)

type config struct {
	sessionsDir string
	socksDir    string
	procRoot    string
}

func defaultConfig() config {
	home, _ := os.UserHomeDir()
	sessDir := os.Getenv("CC_SESSIONS_DIR")
	if sessDir == "" {
		sessDir = filepath.Join(home, ".claude", "sessions")
	}
	socksDir := os.Getenv("CC_SOCKS_DIR")
	if socksDir == "" {
		xdg := os.Getenv("XDG_RUNTIME_DIR")
		if xdg == "" {
			xdg = fmt.Sprintf("/run/user/%d", os.Getuid())
		}
		socksDir = filepath.Join(xdg, "cc-socks")
	}
	return config{sessionsDir: sessDir, socksDir: socksDir, procRoot: "/proc"}
}

func peerSockPath(cfg config, name string) (string, error) {
	if err := peer.ValidatePeerName(name); err != nil {
		return "", err
	}
	p := filepath.Join(cfg.socksDir, "agy-"+name+".sock")
	if len(p) > peer.MaxSunPath {
		return "", fmt.Errorf("socket path too long (%d > %d): %s", len(p), peer.MaxSunPath, p)
	}
	return p, nil
}

func peerInboxPath(cfg config, name string) (string, error) {
	if err := peer.ValidatePeerName(name); err != nil {
		return "", err
	}
	return filepath.Join(cfg.socksDir, "agy-"+name+".inbox.jsonl"), nil
}

func main() {
	os.Exit(run(os.Args[1:], defaultConfig()))
}

func run(args []string, cfg config) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		printUsage(os.Stdout)
		return 0
	}
	cmd := args[0]
	rest := args[1:]
	var err error
	var code int
	switch cmd {
	case "list":
		err = cmdList(cfg)
	case "listen":
		err = cmdListen(cfg, rest)
	case "send":
		err = cmdSend(cfg, rest)
	case "wait":
		code, err = cmdWait(cfg, rest)
	case "inbox":
		err = cmdInbox(cfg, rest)
	case "stop":
		err = cmdStop(cfg, rest)
	default:
		fmt.Fprintf(os.Stderr, "ccpeer: unknown command %q\n", cmd)
		printUsage(os.Stderr)
		return 2
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "ccpeer %s: %v\n", cmd, err)
		if code != 0 {
			return code
		}
		return 1
	}
	return code
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `usage: ccpeer <command> [flags]
  list                                                                  list live Claude Code sessions
  listen --name <name> [--cwd <dir>]                                    register peer and listen for SendMessage replies
  send --to <name|pid> --from <name> [--mode prompting|bypass] [-m msg] send msgV:1 frame (or read stdin)
  wait --name <name> [--after <seq>] [--from <peer>] [--timeout 120s]   block via inotify until next reply arrives
  inbox --name <name> [--last 10]                                       print last N received messages
  stop --name <name>                                                    stop live listener and clean registry + socket
`)
}

func cmdList(cfg config) error {
	entries, err := peer.ScanSessions(cfg.sessionsDir, cfg.procRoot)
	if err != nil {
		return err
	}
	fmt.Println("NAME\tPID\tSTATUS\tKIND\tCWD\tSOCKET")
	for _, e := range entries {
		fmt.Printf("%s\t%d\t%s\t%s\t%s\t%s\n", e.Name, e.PID, e.Status, e.Kind, e.Cwd, e.MessagingSocketPath)
	}
	return nil
}

func detectPeerMetadata(cfg config) (pidDomain, version string) {
	entries, err := peer.ScanSessions(cfg.sessionsDir, cfg.procRoot)
	if err != nil {
		return "", ""
	}
	for _, e := range entries {
		if pidDomain == "" && e.PIDDomain != "" {
			pidDomain = e.PIDDomain
		}
		if version == "" && e.Version != "" {
			version = e.Version
		}
		if pidDomain != "" && version != "" {
			break
		}
	}
	return pidDomain, version
}

func cmdListen(cfg config, args []string) error {
	fs := flag.NewFlagSet("listen", flag.ContinueOnError)
	var name, cwd string
	fs.StringVar(&name, "name", "", "peer name")
	fs.StringVar(&cwd, "cwd", "", "working directory advertised in registry")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if name == "" && fs.NArg() == 1 {
		name = fs.Arg(0)
	}
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	sockPath, err := peerSockPath(cfg, name)
	if err != nil {
		return err
	}
	inboxPath, err := peerInboxPath(cfg, name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.socksDir, 0o700); err != nil {
		return err
	}
	if err := peer.ClearStaleSocket(sockPath); err != nil {
		return err
	}

	// Ensure inbox exists with 0600 and load existing high-water seq.
	existing, err := peer.ReadInbox(inboxPath)
	if err != nil {
		return err
	}
	var seq int64
	for _, r := range existing {
		if r.Seq > seq {
			seq = r.Seq
		}
	}
	inFile, err := os.OpenFile(inboxPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer inFile.Close()
	_ = inFile.Chmod(0o600)

	oldUmask := syscall.Umask(0o077)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sockPath, Net: "unix"})
	syscall.Umask(oldUmask)
	if err != nil {
		return err
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		ln.Close()
		os.Remove(sockPath)
		return err
	}
	defer func() {
		ln.Close()
		os.Remove(sockPath)
	}()

	myPID := os.Getpid()
	pstart, err := peer.ProcStart(cfg.procRoot, myPID)
	if err != nil {
		return err
	}
	sid, err := peer.UUIDv4()
	if err != nil {
		return err
	}
	pidDomain, version := detectPeerMetadata(cfg)
	now := time.Now().UnixMilli()
	regPath, err := peer.WriteEntryAtomic(cfg.sessionsDir, peer.SessionEntry{
		PID:                 myPID,
		SessionID:           sid,
		Cwd:                 cwd,
		StartedAt:           now,
		UpdatedAt:           now,
		StatusUpdatedAt:     now,
		ProcStart:           pstart,
		Version:             version,
		PeerProtocol:        1,
		PeerFeatures:        []string{"notify_idle", "reply_across_default_dirs"},
		Kind:                "bg",
		Entrypoint:          "cli",
		PIDDomain:           pidDomain,
		MessagingSocketPath: sockPath,
		Name:                name,
		NameSource:          "user",
		NameSince:           now,
		Status:              "idle",
	})
	if err != nil {
		return err
	}
	defer os.Remove(regPath)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		ln.Close()
	}()

	myUID := os.Geteuid()
	var mu sync.Mutex
	fmt.Printf("listening name=%s pid=%d sock=%s inbox=%s seq=%d\n", name, myPID, sockPath, inboxPath, seq)

	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		go func(c *net.UnixConn) {
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(peer.SendTimeout))
			peerPID, peerUID, credErr := peer.PeerCred(c)
			if credErr != nil || peerUID != myUID {
				return
			}
			sc := bufio.NewScanner(c)
			sc.Buffer(make([]byte, 64<<10), peer.MaxFrameBytes)
			for sc.Scan() {
				rec, perr := peer.ParseInbound(sc.Bytes(), peerPID)
				if perr != nil {
					fmt.Fprintf(os.Stderr, "ccpeer listen: ignored invalid frame from pid=%d: %v\n", peerPID, perr)
					continue
				}
				mu.Lock()
				seq++
				rec.Seq = seq
				b, merr := json.Marshal(rec)
				if merr == nil {
					_, _ = inFile.Write(append(b, '\n'))
				}
				mu.Unlock()
				printRecord(rec)
			}
		}(conn)
	}
}

func resolveTarget(cfg config, target string) (peer.SessionEntry, error) {
	entries, err := peer.ScanSessions(cfg.sessionsDir, cfg.procRoot)
	if err != nil {
		return peer.SessionEntry{}, err
	}
	var matches []peer.SessionEntry
	for _, e := range entries {
		if e.Name == target || strconv.Itoa(e.PID) == target {
			matches = append(matches, e)
		}
	}
	if len(matches) == 0 {
		var names []string
		for _, e := range entries {
			names = append(names, fmt.Sprintf("%s(%d)", e.Name, e.PID))
		}
		return peer.SessionEntry{}, fmt.Errorf("target %q not found; live sessions: %s", target, strings.Join(names, ", "))
	}
	if len(matches) > 1 {
		var pids []string
		for _, m := range matches {
			pids = append(pids, strconv.Itoa(m.PID))
		}
		return peer.SessionEntry{}, fmt.Errorf("ambiguous target %q (%d matches, use PID: %s)", target, len(matches), strings.Join(pids, ", "))
	}
	return matches[0], nil
}

func cmdSend(cfg config, args []string) error {
	fs := flag.NewFlagSet("send", flag.ContinueOnError)
	var target, fromName, modeStr, msg string
	var oneWay bool
	fs.StringVar(&target, "to", "", "target session name or PID")
	fs.StringVar(&fromName, "from", "", "our registered peer name")
	fs.StringVar(&modeStr, "mode", "prompting", "from-mode: prompting (default) or bypass")
	fs.StringVar(&msg, "m", "", "message text (omit to read stdin)")
	fs.BoolVar(&oneWay, "one-way", false, "allow sending without an active local listener socket")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if target == "" {
		return errors.New("--to is required")
	}
	mode, err := peer.ParseMode(modeStr)
	if err != nil {
		return err
	}
	mySock, err := peerSockPath(cfg, fromName)
	if err != nil {
		return err
	}
	inboxPath, err := peerInboxPath(cfg, fromName)
	if err != nil {
		return err
	}
	if !oneWay {
		c, derr := net.DialTimeout("unix", mySock, time.Second)
		if derr != nil {
			return fmt.Errorf("listener not running at %s (start 'ccpeer listen --name %s' first, or pass --one-way): %w", mySock, fromName, derr)
		}
		c.Close()
	}
	if msg == "" {
		b, rerr := io.ReadAll(os.Stdin)
		if rerr != nil {
			return rerr
		}
		msg = strings.TrimRight(string(b), "\n")
	}
	t, err := resolveTarget(cfg, target)
	if err != nil {
		return err
	}
	if t.MessagingSocketPath == mySock {
		return errors.New("refusing to send message to self")
	}
	recs, _ := peer.ReadInbox(inboxPath)
	var beforeSeq int64
	for _, r := range recs {
		if r.Seq > beforeSeq {
			beforeSeq = r.Seq
		}
	}
	frame, msgID, err := peer.BuildFrame(mySock, fromName, mode, msg)
	if err != nil {
		return err
	}
	if err := peer.SendUnixLine(t.MessagingSocketPath, frame); err != nil {
		return err
	}
	fmt.Printf("sent to=%s pid=%d msg_id=%s mode=%s after_seq=%d\n", t.Name, t.PID, msgID, mode.String(), beforeSeq)
	return nil
}

func cmdWait(cfg config, args []string) (int, error) {
	fs := flag.NewFlagSet("wait", flag.ContinueOnError)
	var name, fromFilter string
	var afterSeq int64
	var timeout time.Duration
	fs.StringVar(&name, "name", "", "our peer name")
	fs.Int64Var(&afterSeq, "after", -1, "wait for seq > after (default: current seq)")
	fs.StringVar(&fromFilter, "from", "", "optional sender name filter")
	fs.DurationVar(&timeout, "timeout", 120*time.Second, "max wait duration")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	inboxPath, err := peerInboxPath(cfg, name)
	if err != nil {
		return 2, err
	}
	if afterSeq < 0 {
		recs, err := peer.ReadInbox(inboxPath)
		if err != nil {
			return 1, err
		}
		afterSeq = 0
		for _, r := range recs {
			if r.Seq > afterSeq {
				afterSeq = r.Seq
			}
		}
	}
	rec, ok, err := peer.WaitInboxRecord(inboxPath, afterSeq, fromFilter, timeout)
	if err != nil {
		return 1, err
	}
	if !ok {
		return 124, fmt.Errorf("timeout after %s waiting for seq > %d in %s", timeout, afterSeq, inboxPath)
	}
	printRecord(rec)
	return 0, nil
}

func cmdInbox(cfg config, args []string) error {
	fs := flag.NewFlagSet("inbox", flag.ContinueOnError)
	var name string
	var last int
	fs.StringVar(&name, "name", "", "our peer name")
	fs.IntVar(&last, "last", 10, "number of most recent messages")
	if err := fs.Parse(args); err != nil {
		return err
	}
	inboxPath, err := peerInboxPath(cfg, name)
	if err != nil {
		return err
	}
	recs, err := peer.ReadInbox(inboxPath)
	if err != nil {
		return err
	}
	fmt.Printf("inbox=%s total=%d\n", inboxPath, len(recs))
	start := 0
	if last > 0 && len(recs) > last {
		start = len(recs) - last
	}
	for _, r := range recs[start:] {
		printRecord(r)
	}
	return nil
}

func cmdStop(cfg config, args []string) error {
	fs := flag.NewFlagSet("stop", flag.ContinueOnError)
	var name string
	fs.StringVar(&name, "name", "", "our peer name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	sockPath, err := peerSockPath(cfg, name)
	if err != nil {
		return err
	}
	entries, err := peer.ScanSessions(cfg.sessionsDir, cfg.procRoot)
	if err != nil {
		return err
	}
	stopped := false
	for _, e := range entries {
		if e.MessagingSocketPath == sockPath {
			if err := syscall.Kill(e.PID, syscall.SIGTERM); err == nil {
				fmt.Printf("stopped name=%s pid=%d\n", name, e.PID)
				stopped = true
			}
		}
	}
	if !stopped {
		_ = peer.ClearStaleSocket(sockPath)
		fmt.Printf("no live listener for name=%s\n", name)
	}
	return nil
}

func printRecord(r peer.InboxRecord) {
	sender := r.FromName
	if sender == "" {
		sender = r.From
	}
	fmt.Printf("--- seq=%d from=%s mode=%s pid=%d msg_id=%s ---\n%s\n",
		r.Seq, sender, r.Mode, r.PeerPID, r.MsgID, r.Body)
}
