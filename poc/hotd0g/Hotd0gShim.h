//
//  Hotd0gShim.h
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

#ifndef Hotd0gShim_h
#define Hotd0gShim_h

#import <Foundation/Foundation.h>

void hd_set_logger(void (^log)(NSString *line));

NSDictionary *hd_connect(void);
NSDictionary *hd_grant(NSString *path);         // M7C10 ladder: photos -> fid -> plain, verified openable

NSDictionary *hd_status(NSString *path);
NSDictionary *hd_list(NSString *path);
NSDictionary *hd_read(NSString *path, unsigned long long offset, unsigned long long maxBytes);

NSDictionary *hd_identity(void);

NSDictionary *hd_fid_grant(NSString *path);     // same ladder; kept for callers that expect the LocalStorage route
NSDictionary *hd_photos_grant(NSString *path);  // same ladder; kept for callers that expect the Photos route

// Mutations. Each one grants the parent directory first, because creating or removing
// a directory entry needs a token for the directory itself, then performs the syscall.
NSDictionary *hd_remove(NSString *path);
NSDictionary *hd_rename(NSString *from, NSString *to);
NSDictionary *hd_copy(NSString *from, NSString *to);
NSDictionary *hd_mkdir(NSString *path);
NSDictionary *hd_write(NSString *path, NSData *data);

// Container names. Keyed by the UUID that names an app's container directory;
// values are { bundleId, name }. Installed-app lookup only, no file access.
NSDictionary *hd_app_map(NSString *dir);

// Exploration. Probe any absolute path without the /private/var/mobile whitelist:
// every route is attempted, and the report says which one — if any — made the path
// openable. Nothing outside the target is touched.
NSDictionary *hd_probe_path(NSString *path);
// Resolve LocalStorage `fid=` values in [from, to] (at most 512 per call) and report
// each distinct path the provider returns, with whether it is then openable. This
// maps what the local provider's namespace can name, not just the home root.
NSDictionary *hd_fid_sweep(unsigned long long from, unsigned long long to);

// Workarounds for paths outside the whitelist. Both are experiments that report what
// they got; neither claims success unless the target is openable afterwards.
// hd_bookmark_dump lists the TOC of a bookmark made for `path` (key, type, text) so a
// forged path record can be aimed at the right one.
NSDictionary *hd_bookmark_dump(NSString *path);
// Rewrite the path record(s) of a bookmark made for the home root to name `target`,
// resolve, consume, and report whether the target opened.
NSDictionary *hd_probe_forged_bookmark(NSString *target);
// Drop a symlink inside Media that points at `target`, then try it through the three
// routes. The link is removed before returning.
NSDictionary *hd_probe_symlink(NSString *target);

NSDictionary *hd_diag(void);                    // run every grant precondition, report each

#endif /* Hotd0gShim_h */
