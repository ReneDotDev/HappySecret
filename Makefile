.PHONY: build test run

build:
	mkdir -p dist
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o dist/happysecret .

test: build
	go test -race ./...
	node --test tests/*.test.mjs

run:
	go run .
