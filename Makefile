.PHONY: install install-1p test selftest lint tui tui-test check clean

install:
	uv sync --extra dev
	uv run playwright install chromium

install-1p:
	uv sync --extra dev --extra onepassword
	uv run playwright install chromium

test:
	uv run --extra dev pytest

selftest:
	uv run rotato selftest --scripted

lint:
	uv run --extra dev ruff check src tests
	uv run --extra dev ruff format --check src tests

VERSION ?= dev

tui:
	cd tui && go build -ldflags "-s -w -X 'main.version=$(VERSION)'" -o rotato-tui .

tui-test:
	cd tui && go test -v ./...

check: lint test tui-test

clean:
	rm -rf tui/rotato-tui .pytest_cache .ruff_cache dist build
