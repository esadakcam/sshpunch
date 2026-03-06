GO ?= go
GOOS ?= $(shell $(GO) env GOOS)
ARCH ?= $(shell $(GO) env GOARCH)
CGO_ENABLED ?= 0
BUILD_DIR ?= build
BUILD_FLAGS ?= -trimpath -buildvcs=false -mod=readonly
STRIP ?= 1

LDFLAGS_BASE := -buildid=
ifeq ($(STRIP),1)
LDFLAGS_BASE += -s -w
endif
LDFLAGS ?= $(LDFLAGS_BASE)

SERVER_BIN := $(BUILD_DIR)/server-$(GOOS)-$(ARCH)
CLIENT_BIN := $(BUILD_DIR)/client-$(GOOS)-$(ARCH)

.PHONY: build server client clean

build: server client

server:
	mkdir -p $(BUILD_DIR)
	CGO_ENABLED=$(CGO_ENABLED) GOOS=$(GOOS) GOARCH=$(ARCH) $(GO) build $(BUILD_FLAGS) -ldflags "$(LDFLAGS)" -o $(SERVER_BIN) ./cmd/server

client:
	mkdir -p $(BUILD_DIR)
	CGO_ENABLED=$(CGO_ENABLED) GOOS=$(GOOS) GOARCH=$(ARCH) $(GO) build $(BUILD_FLAGS) -ldflags "$(LDFLAGS)" -o $(CLIENT_BIN) ./cmd/client

clean:
	rm -f $(SERVER_BIN) $(CLIENT_BIN)
