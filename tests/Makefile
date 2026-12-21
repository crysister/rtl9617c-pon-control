# SPDX-License-Identifier: GPL-2.0-or-later
# Host C unit-test runner for rtl9617c-pon-control.
# Usage: make -C tests check

CC ?= gcc
CFLAGS_COMMON := -std=gnu11 -D_GNU_SOURCE -O1 -g -Wall -Wextra -Werror -I../src
SANITIZERS ?= -fsanitize=address,undefined

.PHONY: check

check:
	@tmpdir=$$(mktemp -d); trap 'rm -rf "$$tmpdir"' EXIT; \
	set -e; \
	$(CC) $(CFLAGS_COMMON) $(SANITIZERS) oam-auth.c ../src/pon-oam.c -o "$$tmpdir/oam-auth"; \
	"$$tmpdir/oam-auth"; \
	$(CC) $(CFLAGS_COMMON) $(SANITIZERS) oam-capabilities.c ../src/pon-oam.c ../src/pon-backend.c \
		-Wl,--wrap=if_nametoindex -Wl,--wrap=ioctl -o "$$tmpdir/oam-capabilities"; \
	"$$tmpdir/oam-capabilities"; \
	$(CC) $(CFLAGS_COMMON) $(SANITIZERS) oam-flags.c ../src/pon-oam.c -o "$$tmpdir/oam-flags"; \
	"$$tmpdir/oam-flags"; \
	$(CC) $(CFLAGS_COMMON) $(SANITIZERS) pon-defaults.c ../src/pon-defaults.c -o "$$tmpdir/pon-defaults"; \
	"$$tmpdir/pon-defaults"
