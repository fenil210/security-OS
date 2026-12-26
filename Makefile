.PHONY: build test e2e check release verify-release demo
build:
	go build -trimpath -o proofgate ./cmd/proofgate
	go build -trimpath -o receipt-target ./examples/receipt-target
test:
	go mod verify
	go vet ./...
	go test -race ./...
e2e: build
	PROOFGATE_TEST_BINARY="$(CURDIR)/proofgate" go test -count=1 ./internal/mcpadapter -run TestOfficialMCPClientApprovalAndReadOnlyStatus
	python3 scripts/e2e.py ./proofgate
	python3 scripts/negative_control.py ./proofgate
	python3 scripts/receipt_demo.py ./proofgate ./receipt-target
check: test e2e
demo: build
	python3 scripts/receipt_demo.py ./proofgate ./receipt-target --guided --report-dir guided-demo
# Cross-build candidates; native Linux/macOS ARM suites run separately in CI.
CHECKSUM ?= $(shell command -v sha256sum >/dev/null 2>&1 && echo sha256sum || echo "shasum -a 256")
release:
	mkdir -p dist
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o dist/proofgate-linux-amd64 ./cmd/proofgate
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o dist/proofgate-linux-arm64 ./cmd/proofgate
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o dist/receipt-target-linux-amd64 ./examples/receipt-target
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o dist/receipt-target-linux-arm64 ./examples/receipt-target
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o dist/proofgate-darwin-arm64 ./cmd/proofgate
	GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -o dist/receipt-target-darwin-arm64 ./examples/receipt-target
	cd dist && $(CHECKSUM) proofgate-linux-amd64 proofgate-linux-arm64 proofgate-darwin-arm64 receipt-target-linux-amd64 receipt-target-linux-arm64 receipt-target-darwin-arm64 > SHA256SUMS
verify-release:
	cd dist && $(CHECKSUM) -c SHA256SUMS
