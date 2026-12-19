CC ?= gcc
CFLAGS := -std=c11 -O3 -fPIC -Wall -Wextra -Wpedantic -Werror -fstack-protector-strong -D_FORTIFY_SOURCE=3
LDFLAGS := -shared -Wl,-z,relro,-z,now -Wl,-z,noexecstack -lm

all: libaegis_omni.so

libaegis_omni.so: omni_core.c omni_core.h
	$(CC) $(CFLAGS) omni_core.c -o $@ $(LDFLAGS)

test: libaegis_omni.so test_omni_core.c
	$(CC) -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror test_omni_core.c omni_core.c -lm -o test_omni_core
	./test_omni_core

asan: test_omni_core.c omni_core.c omni_core.h
	$(CC) -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Wpedantic -Werror test_omni_core.c omni_core.c -lm -o test_omni_core_asan
	./test_omni_core_asan

clean:
	rm -f libaegis_omni.so test_omni_core test_omni_core_asan

.PHONY: all test asan clean
