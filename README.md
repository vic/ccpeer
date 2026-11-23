# ccpeer

ccpeer communicates Claude Code session and an Antigravity session that both work on your
machine. Each one can send a message to the other and wait for the answer.

ccpeer does the plumbing. It keeps a list of live sessions, opens a Unix socket
for each one, and passes messages between them. You run it from a terminal.

## Install

Build it with Nix:

    nix run github:vic/ccpeer

## Use

Start a listener in one session. It registers the session under a name:

    ccpeer listen --name reviewer

From another session, see who is around and send a message:

    ccpeer list
    ccpeer send --to reviewer --from builder -m "can you check the parser change?"

Wait for a reply, or read the last few messages:

    ccpeer wait --name builder --timeout 120s
    ccpeer inbox --name builder --last 10

When you are done, stop the listener. This also cleans up its socket:

    ccpeer stop --name reviewer

Run `ccpeer` with no arguments to see every command and flag.

## Develop

    nix develop
    go test ./...

