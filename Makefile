.SUFFIXES: .c .o

# Pathname of directory to install binary
PREFIX = /usr/bin
# Pathname of directory to install the man page
MANDIR = /usr/man/man1

DEFINES = -DLINUX -DIP_LEN_HORDER 

INSTALL = /usr/bin/install -c
INSTALL_PROGRAM = ${INSTALL}
INSTALL_DATA = ${INSTALL} -m 644

GCC = gcc

INCLUDE = 
CFLAGS = -g -c
COMPILE.c=$(GCC) $(CFLAGS) $(INCLUDE) $(DEFINES)

.c.o:
	$(COMPILE.c) $<

SRCS = cleo.c master.c slave.c util.c in_cksum.c trans_check.c \
	tcp_gen.c ip_gen.c udp_gen.c

OBJS = $(SRCS:.c=.o)

ALL = all


all: $(OBJS)
	$(GCC) -Wall -o cleo $(OBJS)

install:
	[ -d $(PREFIX)] || \
	    (mkdir -p $(PREFIX); chmod 755 $(PREFIX))
	$(INSTALL_PROGRAM) cleo $(PREFIX)/cleo
	[ -d $(MANDIR)] || \
	    (mkdir -p $(MANDIR); chmod 755 $(MANDIR))
	$(INSTALL_DATA) ./cleo.1 $(MANDIR)/cleo.1

clean: FORCE
	$(RM) *.o core cleo

FORCE:

depend:
	makedepend -- $(CFLAGS) -- $(SRCS) 

# DO NOT DELETE THIS LINE -- mkdep uses it.


master.o: constants.h /usr/include/alloca.h /usr/include/asm/errno.h
master.o: /usr/include/asm/socket.h /usr/include/asm/sockios.h
master.o: /usr/include/bits/byteswap.h /usr/include/bits/endian.h
master.o: /usr/include/bits/errno.h /usr/include/bits/in.h
master.o: /usr/include/bits/local_lim.h /usr/include/bits/posix1_lim.h
master.o: /usr/include/bits/posix2_lim.h /usr/include/bits/pthreadtypes.h
master.o: /usr/include/bits/sched.h /usr/include/bits/select.h
master.o: /usr/include/bits/sigset.h /usr/include/bits/sockaddr.h
master.o: /usr/include/bits/socket.h /usr/include/bits/stdio_lim.h
master.o: /usr/include/bits/time.h /usr/include/bits/types.h
master.o: /usr/include/bits/uio.h /usr/include/bits/waitflags.h
master.o: /usr/include/bits/waitstatus.h /usr/include/bits/wchar.h
master.o: /usr/include/bits/wordsize.h /usr/include/bits/xopen_lim.h
master.o: /usr/include/endian.h /usr/include/errno.h /usr/include/features.h
master.o: /usr/include/_G_config.h /usr/include/gconv.h
master.o: /usr/include/gnu/stubs.h /usr/include/libio.h /usr/include/limits.h
master.o: /usr/include/linux/errno.h /usr/include/linux/limits.h
master.o: /usr/include/netinet/in.h /usr/include/stdint.h /usr/include/stdio.h
master.o: /usr/include/stdlib.h /usr/include/sys/cdefs.h
master.o: /usr/include/sys/select.h /usr/include/sys/socket.h
master.o: /usr/include/sys/sysmacros.h /usr/include/sys/types.h
master.o: /usr/include/sys/uio.h /usr/include/time.h /usr/include/wchar.h
master.o: /usr/include/xlocale.h
master.o: /usr/lib/gcc-lib/i386-redhat-linux/2.96/include/limits.h
master.o: /usr/lib/gcc-lib/i386-redhat-linux/2.96/include/stdarg.h
master.o: /usr/lib/gcc-lib/i386-redhat-linux/2.96/include/stddef.h
master.o: /usr/lib/gcc-lib/i386-redhat-linux/2.96/include/syslimits.h
slave.o: constants.h ip.h /usr/include/alloca.h /usr/include/asm/byteorder.h
slave.o: /usr/include/asm/errno.h /usr/include/asm/posix_types.h
slave.o: /usr/include/asm/sigcontext.h /usr/include/asm/socket.h
slave.o: /usr/include/asm/sockios.h /usr/include/asm/types.h
slave.o: /usr/include/bits/byteswap.h /usr/include/bits/confname.h
slave.o: /usr/include/bits/endian.h /usr/include/bits/environments.h
slave.o: /usr/include/bits/errno.h /usr/include/bits/in.h
slave.o: /usr/include/bits/local_lim.h /usr/include/bits/netdb.h
slave.o: /usr/include/bits/posix1_lim.h /usr/include/bits/posix2_lim.h
slave.o: /usr/include/bits/posix_opt.h /usr/include/bits/pthreadtypes.h
slave.o: /usr/include/bits/sched.h /usr/include/bits/select.h
slave.o: /usr/include/bits/sigaction.h /usr/include/bits/sigcontext.h
slave.o: /usr/include/bits/siginfo.h /usr/include/bits/signum.h
slave.o: /usr/include/bits/sigset.h /usr/include/bits/sigstack.h
slave.o: /usr/include/bits/sigthread.h /usr/include/bits/sockaddr.h
slave.o: /usr/include/bits/socket.h /usr/include/bits/stdio_lim.h
slave.o: /usr/include/bits/time.h /usr/include/bits/types.h
slave.o: /usr/include/bits/uio.h /usr/include/bits/waitflags.h
slave.o: /usr/include/bits/waitstatus.h /usr/include/bits/wchar.h
slave.o: /usr/include/bits/wordsize.h /usr/include/bits/xopen_lim.h
slave.o: /usr/include/endian.h /usr/include/errno.h /usr/include/features.h
slave.o: /usr/include/_G_config.h /usr/include/gconv.h /usr/include/getopt.h
slave.o: /usr/include/gnu/stubs.h /usr/include/libio.h /usr/include/limits.h
slave.o: /usr/include/linux/byteorder/generic.h
slave.o: /usr/include/linux/byteorder/little_endian.h
slave.o: /usr/include/linux/byteorder/swab.h /usr/include/linux/errno.h
slave.o: /usr/include/linux/icmp.h /usr/include/linux/ip.h
slave.o: /usr/include/linux/limits.h /usr/include/linux/posix_types.h
slave.o: /usr/include/linux/stddef.h /usr/include/linux/tcp.h
slave.o: /usr/include/linux/types.h /usr/include/linux/udp.h
slave.o: /usr/include/netdb.h /usr/include/netinet/in.h
slave.o: /usr/include/rpc/netdb.h /usr/include/signal.h /usr/include/stdint.h
slave.o: /usr/include/stdio.h /usr/include/stdlib.h /usr/include/sys/cdefs.h
slave.o: /usr/include/sys/select.h /usr/include/sys/socket.h
slave.o: /usr/include/sys/sysmacros.h /usr/include/sys/types.h
slave.o: /usr/include/sys/ucontext.h /usr/include/sys/uio.h
slave.o: /usr/include/time.h /usr/include/ucontext.h /usr/include/unistd.h
slave.o: /usr/include/wchar.h /usr/include/xlocale.h
slave.o: /usr/lib/gcc-lib/i386-redhat-linux/2.96/include/limits.h
slave.o: /usr/lib/gcc-lib/i386-redhat-linux/2.96/include/stdarg.h
slave.o: /usr/lib/gcc-lib/i386-redhat-linux/2.96/include/stddef.h
slave.o: /usr/lib/gcc-lib/i386-redhat-linux/2.96/include/syslimits.h
util.o: constants.h /usr/include/asm/posix_types.h /usr/include/asm/types.h
util.o: /usr/include/bits/endian.h /usr/include/bits/pthreadtypes.h
util.o: /usr/include/bits/sched.h /usr/include/bits/types.h
util.o: /usr/include/ctype.h /usr/include/endian.h /usr/include/features.h
util.o: /usr/include/gnu/stubs.h /usr/include/linux/posix_types.h
util.o: /usr/include/linux/stddef.h /usr/include/linux/types.h
util.o: /usr/include/sys/cdefs.h /usr/include/xlocale.h
util.o: /usr/lib/gcc-lib/i386-redhat-linux/2.96/include/stddef.h
