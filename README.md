# Chat

A Matrix client for FreeBSD-X: accounts on any homeserver, rooms, and talks with one person.
Our own code, written from the Matrix specification (spec.matrix.org). MIT.

So far: the protocol's layer (`src/matrix/`), with no network in it. `json.h` reads and writes
JSON; `api.h` has the requests and what the answers say; `rooms.h` keeps the rooms from one
sync answer to the next. Tests: `tests/matrix_test.cc`.

Not yet: the app itself, pictures and files, end-to-end encrypted rooms.
