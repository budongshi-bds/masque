"""Emit Rust size and offset assertions from the running 64-bit kernel BTF."""
import json
import sys

layouts = {
    "user_msghdr": ("msghdr", "msg_name msg_namelen msg_iov msg_iovlen msg_control msg_controllen msg_flags"),
    "mmsghdr": ("mmsghdr", "msg_hdr msg_len"),
    "cmsghdr": ("cmsghdr", "cmsg_len cmsg_level cmsg_type"),
}
types = json.load(sys.stdin)["types"]
for name, (rust, fields) in layouts.items():
    matches = [item for item in types if item.get("name") == name and item["kind"] == "STRUCT"]
    if len(matches) != 1:
        raise ValueError(f"missing unique kernel {name}")
    struct = matches[0]
    print(f"const _: () = assert!(size_of::<libc::{rust}>() == {struct['size']});")
    members = {m["name"]: m["bits_offset"] for m in struct["members"]}
    for field in fields.split():
        bits = members[field]
        if bits % 8:
            raise ValueError(f"unaligned kernel field {name}.{field}")
        print(f"const _: () = assert!(offset_of!(libc::{rust}, {field}) == {bits // 8});")
