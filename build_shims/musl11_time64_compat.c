/* Compatibility layer for running Zig 0.15.2 (musl 1.2.x time64) dynamically linked
 * executables on OpenWrt armhf musl 1.1.24 (32-bit time_t) with Linux kernel 5.4.250+.
 *
 * Uses exact 32-bit/64-bit conversions; never aliases mismatched struct layouts.
 * Only compiled into executables targeting musl 1.1.24 routers.
 */
#if defined(__arm__) && !defined(__aarch64__)

#define _GNU_SOURCE
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

_Static_assert(sizeof(time_t) == 8, "expected musl 1.2 time64 headers");
_Static_assert(sizeof(struct timespec) == 16, "expected 16-byte timespec");
_Static_assert(offsetof(struct timespec, tv_sec) == 0, "unexpected tv_sec offset");
_Static_assert(offsetof(struct timespec, tv_nsec) == 8, "unexpected tv_nsec offset");
_Static_assert(sizeof(struct timeval) == 16, "expected 16-byte timeval");
_Static_assert(offsetof(struct timeval, tv_sec) == 0, "unexpected timeval tv_sec offset");
_Static_assert(offsetof(struct timeval, tv_usec) == 8, "unexpected timeval tv_usec offset");

struct ktimespec64 {
    int64_t tv_sec;
    int64_t tv_nsec;
};

struct timespec32 {
    int32_t tv_sec;
    int32_t tv_nsec;
};

extern int musl11_clock_gettime(clockid_t clk_id, struct timespec32 *tp) __asm__("clock_gettime");
extern struct tm *musl11_gmtime_r(const int32_t *t, struct tm *res) __asm__("gmtime_r");
extern struct tm *musl11_localtime_r(const int32_t *t, struct tm *res) __asm__("localtime_r");

#ifndef __NR_clock_gettime64
#define __NR_clock_gettime64 403
#endif
#ifndef __NR_clock_nanosleep_time64
#define __NR_clock_nanosleep_time64 407
#endif
#ifndef __NR_recvmmsg_time64
#define __NR_recvmmsg_time64 417
#endif

int __clock_gettime64(clockid_t clk_id, struct timespec *tp)
{
    /* Fast path: musl 1.1.24 vDSO clock_gettime (32-bit time_t, safe until 2038). */
    struct timespec32 ts32;
    if (musl11_clock_gettime(clk_id, &ts32) == 0) {
        tp->tv_sec = (int64_t)ts32.tv_sec;
        tp->tv_nsec = (long)ts32.tv_nsec;
        return 0;
    }
    /* Fallback to kernel 5.4+ clock_gettime64 syscall if needed. */
    struct ktimespec64 kts;
    int r = (int)syscall(__NR_clock_gettime64, clk_id, &kts);
    if (r == 0) {
        tp->tv_sec = kts.tv_sec;
        tp->tv_nsec = (long)kts.tv_nsec;
    }
    return r;
}

int __gettimeofday_time64(struct timeval *tv, void *tz)
{
    (void)tz;
    if (!tv) return 0;
    struct timespec ts;
    int r = __clock_gettime64(CLOCK_REALTIME, &ts);
    if (r == 0) {
        tv->tv_sec = ts.tv_sec;
        tv->tv_usec = ts.tv_nsec / 1000;
    }
    return r;
}

time_t __time64(time_t *tloc)
{
    struct timespec ts;
    if (__clock_gettime64(CLOCK_REALTIME, &ts) != 0) {
        return (time_t)-1;
    }
    if (tloc) *tloc = ts.tv_sec;
    return ts.tv_sec;
}

struct tm *__gmtime64_r(const time_t *timep, struct tm *result)
{
    if (!timep || *timep < INT32_MIN || *timep > INT32_MAX) {
        errno = EOVERFLOW;
        return NULL;
    }
    int32_t t32 = (int32_t)(*timep);
    return musl11_gmtime_r(&t32, result);
}

struct tm *__localtime64_r(const time_t *timep, struct tm *result)
{
    if (!timep || *timep < INT32_MIN || *timep > INT32_MAX) {
        errno = EOVERFLOW;
        return NULL;
    }
    int32_t t32 = (int32_t)(*timep);
    return musl11_localtime_r(&t32, result);
}

int __nanosleep_time64(const struct timespec *req, struct timespec *rem)
{
    struct ktimespec64 kreq = { req->tv_sec, req->tv_nsec };
    struct ktimespec64 krem = { 0, 0 };
    int r = (int)syscall(__NR_clock_nanosleep_time64, CLOCK_REALTIME, 0, &kreq, rem ? &krem : NULL);
    if (rem) {
        rem->tv_sec = krem.tv_sec;
        rem->tv_nsec = (long)krem.tv_nsec;
    }
    return r;
}

int __recvmmsg_time64(int fd, struct mmsghdr *msgvec, unsigned int vlen, int flags, struct timespec *timeout)
{
    struct ktimespec64 kts;
    struct ktimespec64 *ktp = NULL;
    if (timeout) {
        kts.tv_sec = timeout->tv_sec;
        kts.tv_nsec = timeout->tv_nsec;
        ktp = &kts;
    }
    int r = (int)syscall(__NR_recvmmsg_time64, fd, msgvec, vlen, flags, ktp);
    if (r >= 0 && timeout) {
        timeout->tv_sec = kts.tv_sec;
        timeout->tv_nsec = (long)kts.tv_nsec;
    }
    return r;
}

#endif /* defined(__arm__) && !defined(__aarch64__) */
