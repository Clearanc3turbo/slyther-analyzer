.PHONY: all preflight rust-core go-daemon test bench clean

all: rust-core go-daemon

preflight:
	./preflight_check.sh

rust-core:
	cd rust_core && cargo build --release

go-daemon: rust-core
	cd go_controller && CGO_ENABLED=1 go build -ldflags="-s -w" -o ../sqbtc_daemon .

test: rust-core
	cd rust_core && cargo test
	cd go_controller && CGO_ENABLED=1 go test -v -race ./...
	python3 -m unittest sqbtc_grounded_agent.py

bench: rust-core
	cd go_controller && CGO_ENABLED=1 go test -run='^$$' -bench=. -benchmem -benchtime=2s ./...

clean:
	cd rust_core && cargo clean
	rm -f sqbtc_daemon sqbtc_wal.db*
