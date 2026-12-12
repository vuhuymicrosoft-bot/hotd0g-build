#ifndef _XH_h
#define _XH_h

#import <Foundation/Foundation.h>

void hd_set_logger(void (^log)(NSString *line));

NSDictionary *hd_connect(void);
NSDictionary *hd_grant(NSString *path);         // M7C10 ladder: photos -> fid -> plain, verified openable

NSDictionary *hd_status(NSString *path);
NSDictionary *hd_list(NSString *path);
NSDictionary *hd_read(NSString *path, unsigned long long offset, unsigned long long maxBytes);

NSDictionary *hd_fid_grant(NSString *path);
NSDictionary *hd_photos_grant(NSString *path);

NSDictionary *hd_remove(NSString *path);
NSDictionary *hd_rename(NSString *from, NSString *to);
NSDictionary *hd_copy(NSString *from, NSString *to);
NSDictionary *hd_mkdir(NSString *path);
NSDictionary *hd_write(NSString *path, NSData *data);

NSDictionary *hd_app_map(NSString *dir);

#endif
