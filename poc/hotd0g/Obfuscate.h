//
//  Obfuscate.h
//  hotd0g
//
//  Compile-time string obfuscation for C / ObjC.
//  High-value strings (XPC service name, sandbox token prefixes, class names,
//  paths) are XOR-encrypted here and decoded on the stack at the call site.
//  `strings(1)` and IDA's string view will not find them.
//

#ifndef Obfuscate_h
#define Obfuscate_h

#import <Foundation/Foundation.h>
#import <string.h>

static inline char *_obf_decode(char *buf, const unsigned char *enc, int len, unsigned char key) {
    for (int i = 0; i < len; i++) buf[i] = enc[i] ^ key;
    buf[len] = 0;
    return buf;
}

static inline void _obf_cleanup(char **p) { memset(*p, 0, 256); }

#define _Obf_Scoped(var, enc, len, key) \
    char var##_buf[(len) + 1]; \
    _obf_decode(var##_buf, enc, len, key); \
    char *var = var##_buf; \
    __attribute__((cleanup(_obf_cleanup))) char *var##_guard = var##_buf; \
    (void)var##_guard

// Key 0xA5.

// "com.apple.siri.VoiceShortcuts.xpc" (33 bytes)
#define _ENC_XPC_SVC ((const unsigned char []){ \
    0xc6,0xca,0xc8,0x8b,0xc4,0xd5,0xd5,0xc9,0xc0,0x8b, \
    0xd6,0xcc,0xd7,0xcc,0x8b,0xf3,0xca,0xcc,0xc6,0xc0, \
    0xf6,0xcd,0xca,0xd7,0xd1,0xc6,0xd0,0xd1,0xd6,0x8b, \
    0xdd,0xd5,0xc6, 0})
#define _ENC_XPC_SVC_LEN 33
#define _ENC_XPC_SVC_KEY 0xA5

// "com.apple.app-sandbox.read-write" (32 bytes)
#define _ENC_TOK_RW ((const unsigned char []){ \
    0xc6,0xca,0xc8,0x8b,0xc4,0xd5,0xd5,0xc9,0xc0,0x8b, \
    0xc4,0xd5,0xd5,0x88,0xd6,0xc4,0xcb,0xc1,0xc7,0xca, \
    0xdd,0x8b,0xd7,0xc0,0xc4,0xc1,0x88,0xd2,0xd7,0xcc, \
    0xd1,0xc0, 0})
#define _ENC_TOK_RW_LEN 32
#define _ENC_TOK_RW_KEY 0xA5

// "com.apple.app-sandbox.read" (26 bytes)
#define _ENC_TOK_R ((const unsigned char []){ \
    0xc6,0xca,0xc8,0x8b,0xc4,0xd5,0xd5,0xc9,0xc0,0x8b, \
    0xc4,0xd5,0xd5,0x88,0xd6,0xc4,0xcb,0xc1,0xc7,0xca, \
    0xdd,0x8b,0xd7,0xc0,0xc4,0xc1, 0})
#define _ENC_TOK_R_LEN 26
#define _ENC_TOK_R_KEY 0xA5

// "com.apple.security.exception" (28 bytes)
#define _ENC_TOK_EX ((const unsigned char []){ \
    0xc6,0xca,0xc8,0x8b,0xc4,0xd5,0xd5,0xc9,0xc0,0x8b, \
    0xd6,0xc0,0xc6,0xd0,0xd7,0xcc,0xd1,0xdc,0x8b,0xc0, \
    0xdd,0xc6,0xc0,0xd5,0xd1,0xcc,0xca,0xcb, 0})
#define _ENC_TOK_EX_LEN 28
#define _ENC_TOK_EX_KEY 0xA5

// "FPSandboxingURLWrapper" (22 bytes)
#define _ENC_WRAPPER_CLS ((const unsigned char []){ \
    0xe3,0xf5,0xf6,0xc4,0xcb,0xc1,0xc7,0xca,0xdd,0xcc, \
    0xcb,0xc2,0xf0,0xf7,0xe9,0xf2,0xd7,0xc4,0xd5,0xd5, \
    0xc0,0xd7, 0})
#define _ENC_WRAPPER_CLS_LEN 22
#define _ENC_WRAPPER_CLS_KEY 0xA5

// "/private/var/mobile" (19 bytes)
#define _ENC_MOBILE_ROOT ((const unsigned char []){ \
    0x8a,0xd5,0xd7,0xcc,0xd3,0xc4,0xd1,0xc0,0x8a,0xd3, \
    0xc4,0xd7,0x8a,0xc8,0xca,0xc7,0xcc,0xc9,0xc0, 0})
#define _ENC_MOBILE_ROOT_LEN 19
#define _ENC_MOBILE_ROOT_KEY 0xA5

// Convenience macros — each declares a local `char *var`.
#define OBF_XPC_SVC(var)      _Obf_Scoped(var, _ENC_XPC_SVC,      _ENC_XPC_SVC_LEN,      _ENC_XPC_SVC_KEY)
#define OBF_TOK_RW(var)       _Obf_Scoped(var, _ENC_TOK_RW,       _ENC_TOK_RW_LEN,       _ENC_TOK_RW_KEY)
#define OBF_TOK_R(var)        _Obf_Scoped(var, _ENC_TOK_R,        _ENC_TOK_R_LEN,        _ENC_TOK_R_KEY)
#define OBF_TOK_EX(var)       _Obf_Scoped(var, _ENC_TOK_EX,       _ENC_TOK_EX_LEN,       _ENC_TOK_EX_KEY)
#define OBF_WRAPPER_CLS(var)  _Obf_Scoped(var, _ENC_WRAPPER_CLS,  _ENC_WRAPPER_CLS_LEN,  _ENC_WRAPPER_CLS_KEY)
#define OBF_MOBILE_ROOT(var)  _Obf_Scoped(var, _ENC_MOBILE_ROOT,  _ENC_MOBILE_ROOT_LEN,  _ENC_MOBILE_ROOT_KEY)

#endif /* Obfuscate_h */
