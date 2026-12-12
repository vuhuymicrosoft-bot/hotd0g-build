#ifndef _XH_h
#define _XH_h

#import <Foundation/Foundation.h>

#define hd_set_logger _q0
#define hd_connect    _q1
#define hd_grant      _q2
#define hd_status     _q3
#define hd_list       _q4
#define hd_read       _q5
#define hd_fid_grant  _q6
#define hd_photos_grant _q7
#define hd_remove     _q8
#define hd_rename     _q9
#define hd_copy       _qa
#define hd_mkdir      _qb
#define hd_write      _qc
#define hd_app_map    _qd

void hd_set_logger(void (^log)(NSString *line));

NSDictionary *hd_connect(void);
NSDictionary *hd_grant(NSString *path);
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
