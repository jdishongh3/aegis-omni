.PHONY: all build test asan gui sweep self-audit clean

all: build

build:
	$(MAKE) -C native/omni-core libaegis_omni.so
	chmod +x bin/aegis-omni

test: build
	$(MAKE) -C native/omni-core test
	$(MAKE) -C native/omni-core asan
	$(MAKE) -C native/omni-core CC=clang asan
	xvfb-run -a env PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -m unittest discover -s tests -v

gui: build
	./bin/aegis-omni gui

sweep: build
	./bin/aegis-omni sweep --export-dir docs

self-audit: build
	./bin/aegis-omni self-audit

clean:
	$(MAKE) -C native/omni-core clean
