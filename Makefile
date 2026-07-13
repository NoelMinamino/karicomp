.PHONY: all linux-amd64 freebsd-amd64 darwin-arm64 windows-amd64 clean

all: linux-amd64 freebsd-amd64 darwin-arm64 windows-amd64

linux-amd64:
	GOOS=linux GOARCH=amd64 go build -o bin/karicomp-linux-amd64 ./cmd/karicomp

freebsd-amd64:
	GOOS=freebsd GOARCH=amd64 go build -o bin/karicomp-freebsd-amd64 ./cmd/karicomp

darwin-arm64:
	GOOS=darwin GOARCH=arm64 go build -o bin/karicomp-darwin-arm64 ./cmd/karicomp

windows-amd64:
	GOOS=windows GOARCH=amd64 go build -o bin/karicomp-windows-amd64.exe ./cmd/karicomp

clean:
	rm -rf bin/*
