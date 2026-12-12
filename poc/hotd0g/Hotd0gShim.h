#ifndef _XH_h
#define _XH_h

#import <Foundation/Foundation.h>

#define _HV __attribute__((visibility("hidden")))

_HV void hd_set_logger(void (^log)(NSString *line));

_HV NSDictionary *hd_connect(void);
_HV NSDictionary *hd_grant(NSString *path);
_HV NSDictionary *hd_status(NSString *path);
_HV NSDictionary *hd_list(NSString *path);
_HV NSDictionary *hd_read(NSString *path, unsigned long long offset, unsigned long long maxBytes);

_HV NSDictionary *hd_fid_grant(NSString *path);
_HV NSDictionary *hd_photos_grant(NSString *path);

_HV NSDictionary *hd_remove(NSString *path);
_HV NSDictionary *hd_rename(NSString *from, NSString *to);
_HV NSDictionary *hd_copy(NSString *from, NSString *to);
_HV NSDictionary *hd_mkdir(NSString *path);
_HV NSDictionary *hd_write(NSString *path, NSData *data);

_HV NSDictionary *hd_app_map(NSString *dir);

#endif
