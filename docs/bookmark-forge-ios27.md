# Bookmark forge on iOS 27.2.1 — what the blob actually exposes

Evidence: `forge-private_var_containers-20261212-13*.txt` (latest 13:41:57, 43 attempts),
iPhone 14 Pro Max (iPhone15,3), iOS 27.2.1 (24B156). Base `/private/var/mobile/Media`,
target `/private/var/containers`. All attempts ended with the daemon handing back
`/private/var/mobile/Media` and a 203-byte read-write token, or with a refusal.

## Short version

- Rewriting the textual path records is a no-op: the bookmark does not locate the item
  by them. Dropping the component arrays while rewriting every text record yields
  `NSCocoaErrorDomain 4` ("file doesn't exist"), so the text is not even a fallback.
- The blob carries **two ID namespaces**. `0x2012` holds `0x1dc5745000` for Media, while
  `st_ino(Media)` is `0x22` (sandbox token agrees: `…;0000000000000022`). Writing `st_ino`
  of the target (`0x2a`) into `0x2012` changes nothing.
- The coherent name rewrite (all copies + all component strings) returns
  `NSPOSIX 1 EPERM` **including the `/private/var/mobile/Library` control**. That control
  cannot distinguish "bookmark became inconsistent" from "daemon sandbox said no",
  because Library has no token either — the only token in play is `0xF080` for Media.
- The 43 attempts therefore do not prove the forge is impossible. They prove the text
  is not consulted. Before closing the route, two controls are missing: (1) a no-op
  rebuild must still resolve, and (2) `0x2012`'s namespace must be identified.

## Blob anatomy (slim bookmark of `/private/var/mobile/Media`)

| key | type | value |
|---|---|---|
| `0x1004` | `0x0601` array | `private`, `var`, `mobile`, `Media` (string leaves) |
| `0x1005` | `0x0601` array | `0x0A01` marker, then 8-byte IDs `2`, `2`, `0x22` |
| `0x2000` | `0x0601` array | 5 × `0x0303` 4-byte flags |
| `0x2002` | `0x0101` | `/private/var/mobile` |
| `0x2005` | `0x0901` | `file:///private/var/mobile/` |
| `0x2010` | `0x0101` | `User` |
| `0x2011` | `0x0101` | `61706673-7575-6964-0002-766F6C756D07` (APFS volume UUID) |
| `0x2012` | `0x0304` | `0x0000001DC5745000` — item ID, not `st_ino` |
| `0x2013` | `0x0400` | `0x00008074E64EC841` — volume/namespace ID |
| `0x2020` | `0x0201` | 24 bytes (`0x81 … 0x13ef …`) |
| `0xF080` | `0x0201` | 203-byte sandbox extension, `com.apple.app-sandbox.read-write`, path `/private/var/mobile/Media`, inode `0x22` |

The TOC is stored three times (27 entries), which is why a single-key rewrite left stale
copies behind; `RebuildLeaves` addressed that and the result did not change.

## Resolution order

A CF (NSURL) bookmark resolves in roughly this order:

1. item ID + volume ID (`0x2012` / `0x2013`) — path by filesystem object ID;
2. component records (`0x1005`) — walk by ID, one step per component;
3. name records (`0x1004`, `0x2002`, `0x2005`) — the cached rendering.

The dump fits exactly this. The name arrays exist so a bookmark can be rendered without
touching the volume; resolution prefers the ID records. That is why every path edit was
silently ignored, and why removing `0x1004`/`0x1005` broke resolution even though the
text said the right thing.

`0xF080` is a separate matter: the extension is MAC-bound to the literal path and inode.
Editing its path text invalidates the extension rather than retargeting it, and the
daemon's own sandbox only reaches what that extension covers (Media). A redirected
bookmark that resolves outside Media has no token to open the result with, which is the
other possible reading of the Library-control EPERM.

## What the 43 attempts establish

| edit | outcome | reading |
|---|---|---|
| `0x2002`, `0x2005`, `0xF080`, every copy, absolute / relative / bare component | resolves Media, 203 B | text not consulted |
| single `0x1004` child (`mobile` or `Media`) | resolves Media | names not consulted while IDs are present |
| `0x1004` child replaced by a path with slashes | EPERM | malformed component |
| all component strings + all path text (coherent names) | EPERM | blob rejected or target denied |
| coherent names → `/private/var/mobile/Library` (control) | EPERM | no separation: Library also has no token |
| `0x2012 := st_ino(target)` = `0x2a` | resolves Media | wrong ID namespace |
| drop `0x1004` + `0x1005`, rewrite text | `NSCocoaErrorDomain 4` | arrays are required; text is not a fallback |

## The two ID namespaces

- Component IDs in `0x1005` (`2`, `2`, `0x22`) live in the small, sandbox-visible inode
  space: the last one equals `st_ino(Media)` and the `0x22` inside the `0xF080` token.
- `0x2012` is three orders of magnitude larger. It is not `st_ino` and it is not derived
  from it. Writing `st_ino(target)` there either names nothing or names a different
  object, so the resolver falls back to the cached path — Media.

Media and `/private/var/containers` are on the same volume (`0x2011`), so the volume ID
is not the differentiator.

## Missing controls

Run these before declaring the forge dead:

1. **No-op rebuild.** `RebuildLeaves(bm, @{}, @{})` and resolve. If this does not return
   Media, the container rewrite itself (TOC layout, offsets, dropped records) is what
   broke every attempt, and none of the negative results above mean anything.
2. **Identity edit.** `RebuildWithKey` with the record's existing bytes and type.
3. **`fsgetpath` on the blob's own IDs.** `FsGetPath(fsid, 0x1dc5745000)` — does it name
   Media? Also try `0x22` and `0x2a`. This settles which namespace `0x2012` uses, using
   the syscall the resolver itself uses.
4. **`getattrlist(ATTR_CMN_FILEID)` on Media and the target.** If it returns a
   `0x1dc5…`-style value rather than `st_ino`, the target's real ID is obtainable and one
   fully ID-coherent forge (`0x2012` + every `0x1005` ID + every name, one pass) is
   justified.
5. **Token boundary.** A redirect to a path the embedded Media token still covers (a
   child of Media) would separate "blob rejected" from "daemon sandbox denied". Needs a
   fifth component in the `0x1004`/`0x1005` arrays; the current builder cannot append a
   record to an array yet.

## Repo hooks

- `hd_forge_bookmark` — `poc/hotd0g/Hotd0gShim.m` (attempt ladder).
- `RebuildLeaves` / `BMEmitMulti` — container rewrite used by every attempt.
- `FsGetPath` — `fsgetpath(2)` wrapper, already used by `hd_inode_sweep`.
- `HDResolveBookmark` / `ConsumeScope` — resolve through `siriactionsd` and consume the
  returned extension.
