/* Print Rust const assertions using the target C compiler and its headers.
 * Build the kernel and libc views separately to avoid conflicting tags. */
#define _GNU_SOURCE
#include <stddef.h>
#include <stdio.h>
#ifdef KERNEL_UAPI
#include <asm/termbits.h>
#include <linux/filter.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/socket.h>
#include <linux/time_types.h>
#include <linux/uio.h>
#else
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <termios.h>
#endif

#define LAYOUT(c, r) do { \
    printf("const _: () = assert!(size_of::<libc::%s>() == %zu);\n", #r, sizeof(struct c)); \
    printf("const _: () = assert!(align_of::<libc::%s>() == %zu);\n", #r, _Alignof(struct c)); \
} while (0)
#define OFFSET(c, r, f) printf("const _: () = assert!(offset_of!(libc::%s, %s) == %zu);\n", #r, #f, offsetof(struct c, f))

int main(void) {
    LAYOUT(sockaddr_in, sockaddr_in);
    OFFSET(sockaddr_in, sockaddr_in, sin_addr);
    LAYOUT(sockaddr_in6, sockaddr_in6);
    OFFSET(sockaddr_in6, sockaddr_in6, sin6_scope_id);
    LAYOUT(iovec, iovec);
    OFFSET(iovec, iovec, iov_len);
#ifdef KERNEL_UAPI
    LAYOUT(sock_filter, sock_filter);
    OFFSET(sock_filter, sock_filter, code);
    OFFSET(sock_filter, sock_filter, jt);
    OFFSET(sock_filter, sock_filter, jf);
    OFFSET(sock_filter, sock_filter, k);
    LAYOUT(sock_fprog, sock_fprog);
    OFFSET(sock_fprog, sock_fprog, len);
    OFFSET(sock_fprog, sock_fprog, filter);
    LAYOUT(__kernel_sockaddr_storage, sockaddr_storage);
    LAYOUT(__kernel_timespec, timespec);
    LAYOUT(__kernel_itimerspec, itimerspec);
    OFFSET(__kernel_itimerspec, itimerspec, it_value);
#else
    LAYOUT(termios, termios);
    LAYOUT(sockaddr_storage, sockaddr_storage);
    LAYOUT(timespec, timespec);
    LAYOUT(itimerspec, itimerspec);
    OFFSET(itimerspec, itimerspec, it_value);
    LAYOUT(mmsghdr, mmsghdr);
    OFFSET(mmsghdr, mmsghdr, msg_len);
    LAYOUT(msghdr, msghdr);
    OFFSET(msghdr, msghdr, msg_namelen);
    OFFSET(msghdr, msghdr, msg_iov);
    OFFSET(msghdr, msghdr, msg_iovlen);
    OFFSET(msghdr, msghdr, msg_control);
    OFFSET(msghdr, msghdr, msg_controllen);
    OFFSET(msghdr, msghdr, msg_flags);
    LAYOUT(cmsghdr, cmsghdr);
    OFFSET(cmsghdr, cmsghdr, cmsg_type);
#endif
    /* TCGETS marshals the kernel prefix. libc may store more control
       characters and speeds after that prefix. */
    OFFSET(termios, termios, c_iflag);
    OFFSET(termios, termios, c_oflag);
    OFFSET(termios, termios, c_cflag);
    OFFSET(termios, termios, c_lflag);
    OFFSET(termios, termios, c_line);
    OFFSET(termios, termios, c_cc);
    return 0;
}
