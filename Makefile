ifeq ($(PREFIX),)
	PREFIX := /usr/local
endif
DESTDIR =

CC := gcc
CFLAGS += -std=c99 -Wall -O3 -Wl,--build-id=none -pthread -lpthread
STRIPFLAGS += -s -R ".comment"
TEST_BIN := route-chain-test
TEST_CFLAGS = -std=c99 -Wall -O3 -pthread $(shell pkg-config --cflags cmocka)
TEST_LIBS = -pthread $(shell pkg-config --libs cmocka)

default: route-chain.c
	${CC} ${CFLAGS} -o route-chain route-chain.c
	strip ${STRIPFLAGS} route-chain

static: route-chain.c
	${CC} ${CFLAGS} -static -o route-chain route-chain.c
	strip ${STRIPFLAGS} route-chain

install: default
	install -d '$(DESTDIR)$(PREFIX)/bin/'
	install -m 755 route-chain '$(DESTDIR)$(PREFIX)/bin/'

install-static: static
	install -d '$(DESTDIR)$(PREFIX)/bin/'
	install -m 755 route-chain '$(DESTDIR)$(PREFIX)/bin/'

test: route-chain.c route-chain_test.c
	${CC} ${TEST_CFLAGS} -o ${TEST_BIN} route-chain_test.c ${TEST_LIBS}
	./${TEST_BIN}

clean:
	rm -f route-chain route-chain-test
