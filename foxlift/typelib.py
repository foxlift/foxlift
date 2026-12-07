# ABOUTME: Static PE TYPELIB resource extractor and Microsoft MSFT Type Library reader.
# ABOUTME: Bounds-validated, offline, zero COM/OleAut32 calls; recovers LIBID, CLSIDs, IIDs, and members.

from __future__ import annotations

import os
import re
import struct
import tempfile
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from foxlift.dbf import refuse_corpus_dest

TYPEKINDS = {
    0: "TKIND_ENUM",
    1: "TKIND_RECORD",
    2: "TKIND_MODULE",
    3: "TKIND_INTERFACE",
    4: "TKIND_DISPATCH",
    5: "TKIND_COCLASS",
    6: "TKIND_ALIAS",
    7: "TKIND_UNION",
}

_VT_NAMES = {
    0: "VT_EMPTY",
    1: "VT_NULL",
    2: "VT_I2",
    3: "VT_I4",
    4: "VT_R4",
    5: "VT_R8",
    6: "VT_CY",
    7: "VT_DATE",
    8: "VT_BSTR",
    9: "VT_DISPATCH",
    10: "VT_ERROR",
    11: "VT_BOOL",
    12: "VT_VARIANT",
    13: "VT_UNKNOWN",
    14: "VT_DECIMAL",
    16: "VT_I1",
    17: "VT_UI1",
    18: "VT_UI2",
    19: "VT_UI4",
    20: "VT_I8",
    21: "VT_UI8",
    22: "VT_INT",
    23: "VT_UINT",
    24: "VT_VOID",
    25: "VT_HRESULT",
    26: "VT_PTR",
    27: "VT_SAFEARRAY",
    28: "VT_CARRAY",
    29: "VT_USERDEFINED",
    30: "VT_LPSTR",
    31: "VT_LPWSTR",
}

_INVKINDS = {
    1: "FUNC",
    2: "PROPGET",
    4: "PROPPUT",
    8: "PROPPUTREF",
}

_VFP_SCALAR_TYPES = {
    "VT_VARIANT": "VARIANT",
    "VT_BSTR": "STRING",
    "VT_BOOL": "LOGICAL",
    "VT_I4": "INTEGER",
    "VT_I2": "SHORT",
    "VT_R8": "DOUBLE",
    "VT_R4": "SINGLE",
    "VT_CY": "CURRENCY",
    "VT_DATE": "DATE",
    "VT_DISPATCH": "OBJECT",
    "VT_UNKNOWN": "OBJECT",
}

_MAX_RSRC_ENTRIES = 4096
_MAX_TYPEINFOS = 4096
_MAX_MEMBERS = 4096
_MAX_REF_CHAIN = 256
_MAX_TYPEDESC_DEPTH = 6


@dataclass(frozen=True)
class ParamSignature:
    """One statically decoded COM method parameter from an MSFT FuncDesc."""

    name: str | None
    vt_type: str
    flags: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {"name": self.name, "type": self.vt_type, "flags": list(self.flags)}


@dataclass(frozen=True)
class MethodSignature:
    """One statically decoded COM method or property accessor from an MSFT FuncDesc."""

    dispid: int
    invkind: str
    name: str | None
    ret_type: str
    params: tuple[ParamSignature, ...] = ()
    helpstring: str | None = None

    def to_dict(self) -> dict:
        out = {
            "dispid": self.dispid,
            "invkind": self.invkind,
            "name": self.name,
            "ret_type": self.ret_type,
            "params": [p.to_dict() for p in self.params],
        }
        if self.helpstring is not None:
            out["helpstring"] = self.helpstring
        return out


@dataclass(frozen=True)
class EmbeddedTypeLib:
    """One TYPELIB resource extracted from a PE resource directory."""

    resource_id: int | str
    language_id: int | str
    file_offset: int
    size: int
    data: bytes


@dataclass(frozen=True)
class TypeInfoSummary:
    """Static summary of one MSFT TypeInfo record."""

    index: int
    name: str | None
    kind: str
    guid: str | None
    doc: str | None
    func_names: list[str] = field(default_factory=list)
    var_names: list[str] = field(default_factory=list)
    impl_targets: list[str] = field(default_factory=list)
    external_impl_count: int = 0
    methods_detail: list[MethodSignature] = field(default_factory=list)


@dataclass(frozen=True)
class TypeLibInfo:
    """Static summary of a parsed Microsoft MSFT Type Library."""

    size: int
    msft_version: str
    lib_version: str
    lcid: int
    library_name: str | None
    library_guid: str | None
    helpstring: str | None
    typeinfos: list[TypeInfoSummary] = field(default_factory=list)

    def coclasses(self) -> list[dict]:
        """Return CoClass records paired with their primary internal dispatch/interface IID."""
        by_name = {(ti.name or "").lower(): ti for ti in self.typeinfos if ti.kind != "TKIND_COCLASS"}
        out: list[dict] = []
        for ti in self.typeinfos:
            if ti.kind != "TKIND_COCLASS":
                continue
            primary = by_name.get(ti.impl_targets[0].lower()) if ti.impl_targets else None
            out.append(
                {
                    "name": ti.name,
                    "clsid": ti.guid,
                    "interface": primary.name if primary else None,
                    "iid": primary.guid if primary else None,
                    "methods": list(primary.func_names) if primary else [],
                    "methods_detail": [m.to_dict() for m in primary.methods_detail] if primary else [],
                    "properties": list(primary.var_names) if primary else [],
                    "impl_targets": list(ti.impl_targets),
                    "external_impl_count": ti.external_impl_count,
                }
            )
        return out

    def to_dict(self) -> dict:
        return {
            "format": "MSFT",
            "size": self.size,
            "msft_version": self.msft_version,
            "lib_version": self.lib_version,
            "lcid": self.lcid,
            "library_name": self.library_name,
            "library_guid": self.library_guid,
            "helpstring": self.helpstring,
            "typeinfo_count": len(self.typeinfos),
            "coclasses": self.coclasses(),
            "typeinfos": [
                {
                    "index": ti.index,
                    "name": ti.name,
                    "kind": ti.kind,
                    "guid": ti.guid,
                    "doc": ti.doc,
                    "func_names": list(ti.func_names),
                    "methods_detail": [m.to_dict() for m in ti.methods_detail],
                    "var_names": list(ti.var_names),
                    "impl_targets": list(ti.impl_targets),
                    "external_impl_count": ti.external_impl_count,
                }
                for ti in self.typeinfos
            ],
        }


def extract_pe_typelibs(buf: bytes) -> list[EmbeddedTypeLib]:
    """Extract embedded TYPELIB resources from a PE32/PE32+ resource directory.

    Returns an empty list for non-PE files, PE files without a resource directory,
    or malformed/out-of-bounds PE headers. Never performs magic scanning.
    """
    n = len(buf)
    if n < 0x40 or buf[:2] != b"MZ":
        return []
    e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
    if e_lfanew > n - 24 or buf[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return []
    nsec = struct.unpack_from("<H", buf, e_lfanew + 6)[0]
    opt_size = struct.unpack_from("<H", buf, e_lfanew + 20)[0]
    opt_off = e_lfanew + 24
    if opt_size < 2 or opt_off + opt_size > n:
        return []
    opt_magic = struct.unpack_from("<H", buf, opt_off)[0]
    if opt_magic == 0x10B:  # PE32
        num_dd_off, dd_off = opt_off + 92, opt_off + 96
    elif opt_magic == 0x20B:  # PE32+
        num_dd_off, dd_off = opt_off + 108, opt_off + 112
    else:
        return []
    if num_dd_off + 4 > opt_off + opt_size or dd_off + 24 > opt_off + opt_size:
        return []
    num_dd = struct.unpack_from("<I", buf, num_dd_off)[0]
    if num_dd <= 2:
        return []
    rsrc_rva, rsrc_size = struct.unpack_from("<II", buf, dd_off + 16)
    if rsrc_rva == 0 or rsrc_size == 0:
        return []

    sectab = opt_off + opt_size
    if nsec > 96 or sectab + 40 * nsec > n:
        return []
    sections: list[tuple[int, int, int]] = []
    for i in range(nsec):
        o = sectab + 40 * i
        _vsize, vrva, rsz, rraw = struct.unpack_from("<IIII", buf, o + 8)
        if rsz > 0 and rraw + rsz <= n:
            sections.append((vrva, rraw, rsz))

    def rva_to_off(rva: int, length: int = 1) -> int | None:
        if length < 0:
            return None
        for vrva, rraw, rsz in sections:
            if vrva <= rva and rva - vrva + length <= rsz:
                off = rraw + (rva - vrva)
                if off + length <= n:
                    return off
        return None

    rsrc_base = rva_to_off(rsrc_rva, rsrc_size)
    if rsrc_base is None:
        return []
    rsrc_limit = rsrc_base + rsrc_size

    def read_dir(dir_rel: int, seen: set[int]) -> list[tuple[int | str, bool, int]]:
        if dir_rel in seen:
            return []
        seen.add(dir_rel)
        off = rsrc_base + dir_rel
        if off < rsrc_base or off + 16 > rsrc_limit:
            return []
        n_named, n_id = struct.unpack_from("<HH", buf, off + 12)
        total = n_named + n_id
        if total > _MAX_RSRC_ENTRIES or off + 16 + 8 * total > rsrc_limit:
            return []
        entries: list[tuple[int | str, bool, int]] = []
        for k in range(total):
            eo = off + 16 + 8 * k
            name_or_id, data_or_sub = struct.unpack_from("<II", buf, eo)
            if name_or_id & 0x80000000:
                s_off = rsrc_base + (name_or_id & 0x7FFFFFFF)
                if s_off < rsrc_base or s_off + 2 > rsrc_limit:
                    continue
                slen = struct.unpack_from("<H", buf, s_off)[0]
                if s_off + 2 + 2 * slen > rsrc_limit:
                    continue
                key: int | str = buf[s_off + 2 : s_off + 2 + 2 * slen].decode("utf-16-le", "replace")
            else:
                key = name_or_id
            entries.append((key, bool(data_or_sub & 0x80000000), data_or_sub & 0x7FFFFFFF))
        return entries

    found: list[EmbeddedTypeLib] = []
    seen_dirs: set[int] = set()
    payload_bytes = 0
    for tkey, tis_dir, toff in read_dir(0, seen_dirs):
        if not (isinstance(tkey, str) and tkey.upper() == "TYPELIB" and tis_dir):
            continue
        for nkey, nis_dir, noff in read_dir(toff, seen_dirs):
            if not nis_dir:
                continue
            for lkey, lis_dir, loff in read_dir(noff, seen_dirs):
                if lis_dir:
                    continue
                do = rsrc_base + loff
                if do < rsrc_base or do + 16 > rsrc_limit:
                    continue
                data_rva, data_sz, _cp, _res = struct.unpack_from("<IIII", buf, do)
                if data_sz == 0:
                    continue
                file_off = rva_to_off(data_rva, data_sz)
                if file_off is None:
                    continue
                payload_bytes += data_sz
                if len(found) >= _MAX_RSRC_ENTRIES or payload_bytes > n:
                    raise ValueError("embedded type libraries exceed input size or resource count limit")
                found.append(
                    EmbeddedTypeLib(
                        resource_id=nkey,
                        language_id=lkey,
                        file_offset=file_off,
                        size=data_sz,
                        data=buf[file_off : file_off + data_sz],
                    )
                )
    return found


def _read_guid(buf: bytes, seg_off: int, seg_len: int, guid_off: int) -> str | None:
    if guid_off < 0 or seg_off < 0 or guid_off + 16 > seg_len:
        return None
    pos = seg_off + guid_off
    if pos + 16 > len(buf):
        return None
    return "{" + str(uuid.UUID(bytes_le=buf[pos : pos + 16])).upper() + "}"


def _read_name(buf: bytes, seg_off: int, seg_len: int, name_off: int) -> str | None:
    if name_off < 0 or seg_off < 0 or name_off + 12 > seg_len:
        return None
    pos = seg_off + name_off
    if pos + 12 > len(buf):
        return None
    nlen = buf[pos + 8]
    if name_off + 12 + nlen > seg_len or pos + 12 + nlen > len(buf):
        return None
    return buf[pos + 12 : pos + 12 + nlen].decode("cp1252", "replace")


def _read_string(buf: bytes, seg_off: int, seg_len: int, str_off: int) -> str | None:
    if str_off < 0 or seg_off < 0 or str_off + 2 > seg_len:
        return None
    pos = seg_off + str_off
    if pos + 2 > len(buf):
        return None
    slen = struct.unpack_from("<H", buf, pos)[0]
    if str_off + 2 + slen > seg_len or pos + 2 + slen > len(buf):
        return None
    return buf[pos + 2 : pos + 2 + slen].decode("cp1252", "replace")


def parse_msft_typelib(buf: bytes) -> TypeLibInfo:
    """Statically parse a Microsoft MSFT Type Library binary with full bounds validation."""
    n = len(buf)
    if n < 84 or buf[:4] != b"MSFT":
        raise ValueError("not an MSFT type library (missing MSFT header)")

    (
        ver_major,
        ver_minor,
        guid_off,
        lcid,
        _lcid2,
        varflags,
        version,
        _flags,
        nrtypeinfos,
        helpstring_off,
        _helpstringcontext,
        _helpcontext,
        _nametablecount,
        _nametablechars,
        name_off,
        _helpfile,
        _customdataoffset,
        _res44,
        _res48,
        _dispatchpos,
        _nimpinfos,
    ) = struct.unpack_from("<HHiiiiiiiiiiiiiiiiiii", buf, 4)

    if nrtypeinfos < 0 or nrtypeinfos > _MAX_TYPEINFOS:
        raise ValueError(f"invalid MSFT TypeInfo count: {nrtypeinfos}")

    pos = 84 + (4 if (varflags & 0x100) else 0)
    if pos + 4 * nrtypeinfos + 15 * 16 > n:
        raise ValueError("truncated MSFT TypeInfo offset or segment directory")

    ti_offsets = struct.unpack_from(f"<{nrtypeinfos}I", buf, pos)
    pos += 4 * nrtypeinfos

    segs: list[tuple[int, int]] = []
    for _ in range(15):
        s_off, s_len, _r1, _r2 = struct.unpack_from("<iiii", buf, pos)
        if s_len < 0 or (s_len > 0 and (s_off < 0 or s_off + s_len > n)):
            raise ValueError(f"out-of-bounds MSFT segment ({s_off}, {s_len})")
        segs.append((s_off, s_len))
        pos += 16

    ti_seg_off, ti_seg_len = segs[0]
    ref_seg_off, ref_seg_len = segs[3]
    guid_seg_off, guid_seg_len = segs[5]
    name_seg_off, name_seg_len = segs[7]
    str_seg_off, str_seg_len = segs[8]
    td_seg_off, td_seg_len = segs[9]

    def decode_vt(raw_t: int, depth: int = 0) -> str:
        if depth > _MAX_TYPEDESC_DEPTH:
            return f"TD(0x{raw_t & 0xFFFFFFFF:x})"
        if raw_t & 0x80000000:
            vt = raw_t & 0x7FFF
            return _VT_NAMES.get(vt, f"VT_{vt}")
        if td_seg_off >= 0 and 0 <= raw_t and raw_t + 8 <= td_seg_len:
            vt, _r, arg = struct.unpack_from("<HHI", buf, td_seg_off + raw_t)
            if vt == 26:
                return f"*{decode_vt(arg, depth + 1)}"
            return _VT_NAMES.get(vt, f"VT_{vt}")
        return f"TD(0x{raw_t & 0xFFFFFFFF:x})"

    index_by_offset = {offset: index for index, offset in enumerate(ti_offsets)}
    raw_tis: list[
        tuple[int, str | None, str, str | None, str | None, list[str], list[str], list[int], int, list[MethodSignature]]
    ] = []
    member_count = 0
    for idx in range(nrtypeinfos):
        ti_rel = ti_offsets[idx]
        if ti_rel + 100 > ti_seg_len:
            raise ValueError(f"out-of-bounds MSFT TypeInfo[{idx}] offset {ti_rel}")
        base = ti_seg_off + ti_rel
        fields = struct.unpack_from("<25i", buf, base)
        typekind = fields[0] & 0xF
        memoffset = fields[1]
        c_func = fields[6] & 0xFFFF
        c_var = (fields[6] >> 16) & 0xFFFF
        ti_guid_off = fields[11]
        ti_name_off = fields[13]
        ti_doc_off = fields[15]
        c_impl = fields[19] & 0xFFFF
        datatype1 = fields[21]

        ti_name = _read_name(buf, name_seg_off, name_seg_len, ti_name_off)
        ti_guid = _read_guid(buf, guid_seg_off, guid_seg_len, ti_guid_off)
        ti_doc = _read_string(buf, str_seg_off, str_seg_len, ti_doc_off)

        func_names: list[str] = []
        var_names: list[str] = []
        methods_detail: list[MethodSignature] = []
        total_members = c_func + c_var
        member_count += total_members
        if total_members > _MAX_MEMBERS or member_count > n // 4:
            raise ValueError(f"invalid MSFT member count ({total_members}) on TypeInfo[{idx}]")
        if memoffset >= 0 and total_members > 0:
            if memoffset + 4 > n:
                raise ValueError(f"truncated MSFT member block on TypeInfo[{idx}]")
            block_size = struct.unpack_from("<I", buf, memoffset)[0]
            memids_off = memoffset + 4 + block_size
            names_arr_off = memids_off + total_members * 4
            roffs_arr_off = names_arr_off + total_members * 4
            if names_arr_off + total_members * 4 > n:
                raise ValueError(f"truncated MSFT member names array on TypeInfo[{idx}]")
            m_memids = struct.unpack_from(f"<{total_members}i", buf, memids_off)
            m_name_offs = struct.unpack_from(f"<{total_members}i", buf, names_arr_off)
            for m_i, mno in enumerate(m_name_offs):
                mnm = _read_name(buf, name_seg_off, name_seg_len, mno)
                if mnm is not None:
                    (func_names if m_i < c_func else var_names).append(mnm)
            if c_func > 0 and block_size > 0 and roffs_arr_off + total_members * 4 <= n:
                m_roffs = struct.unpack_from(f"<{total_members}I", buf, roffs_arr_off)
                for m_i in range(c_func):
                    ro = memoffset + 4 + m_roffs[m_i]
                    if ro + 24 > memoffset + 4 + block_size or ro + 24 > n:
                        continue
                    rec_sz, _res, ret_t, _fl, _vtoff, _fdsz, fkccic, nrargs, _nropt = struct.unpack_from(
                        "<HHiIHHIHH", buf, ro
                    )
                    if rec_sz < 24 or ro + rec_sz > memoffset + 4 + block_size or ro + rec_sz > n:
                        continue
                    invkind = _INVKINDS.get((fkccic >> 3) & 0xF, f"INV_{(fkccic >> 3) & 0xF}")
                    p_start = ro + rec_sz - 12 * nrargs
                    opt_bytes = p_start - (ro + 24)
                    method_help: str | None = None
                    if opt_bytes >= 8:
                        o_help_str = struct.unpack_from("<i", buf, ro + 28)[0]
                        if o_help_str >= 0:
                            method_help = _read_string(buf, str_seg_off, str_seg_len, o_help_str)
                    params: list[ParamSignature] = []
                    if nrargs <= 256 and p_start >= ro + 24:
                        for p_i in range(nrargs):
                            pdt, pon, pfl = struct.unpack_from("<iiI", buf, p_start + 12 * p_i)
                            pflags = tuple(
                                lbl
                                for bit, lbl in ((1, "in"), (2, "out"), (8, "retval"), (16, "opt"))
                                if pfl & bit
                            )
                            params.append(
                                ParamSignature(
                                    name=_read_name(buf, name_seg_off, name_seg_len, pon),
                                    vt_type=decode_vt(pdt),
                                    flags=pflags,
                                )
                            )
                    methods_detail.append(
                        MethodSignature(
                            dispid=m_memids[m_i],
                            invkind=invkind,
                            name=_read_name(buf, name_seg_off, name_seg_len, m_name_offs[m_i]),
                            ret_type=decode_vt(ret_t),
                            params=tuple(params),
                            helpstring=method_help,
                        )
                    )

        internal_impls: list[int] = []
        external_impls = 0
        if typekind == 5 and c_impl > 0 and ref_seg_off >= 0 and datatype1 >= 0:
            cur_ref = datatype1
            seen_refs: set[int] = set()
            steps = 0
            while cur_ref >= 0 and cur_ref not in seen_refs and steps < min(c_impl, _MAX_REF_CHAIN):
                if cur_ref + 16 > ref_seg_len:
                    raise ValueError(f"out-of-bounds MSFT RefTab offset {cur_ref}")
                seen_refs.add(cur_ref)
                steps += 1
                reftype, impl_flags, _cust, next_ref = struct.unpack_from("<iiii", buf, ref_seg_off + cur_ref)
                if reftype & 1:
                    external_impls += 1
                elif reftype in index_by_offset:
                    target = index_by_offset[reftype]
                    if impl_flags & 1 and not impl_flags & 2:
                        internal_impls.insert(0, target)  # default non-source interface
                    else:
                        internal_impls.append(target)
                cur_ref = next_ref

        raw_tis.append(
            (
                idx,
                ti_name,
                TYPEKINDS.get(typekind, f"TKIND_{typekind}"),
                ti_guid,
                ti_doc,
                func_names,
                var_names,
                internal_impls,
                external_impls,
                methods_detail,
            )
        )

    idx_to_name = {item[0]: item[1] for item in raw_tis}
    typeinfos = [
        TypeInfoSummary(
            index=idx,
            name=ti_name,
            kind=kind,
            guid=ti_guid,
            doc=ti_doc,
            func_names=func_names,
            var_names=var_names,
            impl_targets=[idx_to_name[t] for t in internal_impls if t in idx_to_name and idx_to_name[t]],
            external_impl_count=external_impls,
            methods_detail=methods_detail,
        )
        for idx, ti_name, kind, ti_guid, ti_doc, func_names, var_names, internal_impls, external_impls, methods_detail in raw_tis
    ]

    return TypeLibInfo(
        size=n,
        msft_version=f"{ver_major}.{ver_minor}",
        lib_version=f"{version & 0xFFFF}.{(version >> 16) & 0xFFFF}",
        lcid=lcid,
        library_name=_read_name(buf, name_seg_off, name_seg_len, name_off),
        library_guid=_read_guid(buf, guid_seg_off, guid_seg_len, guid_off),
        helpstring=_read_string(buf, str_seg_off, str_seg_len, helpstring_off),
        typeinfos=typeinfos,
    )


def inspect_pe_typelibs(buf: bytes) -> list[dict]:
    """Extract and statically parse all embedded PE TYPELIB resources."""
    out: list[dict] = []
    for emb in extract_pe_typelibs(buf):
        rec: dict = {
            "resource_id": emb.resource_id,
            "language_id": emb.language_id,
            "file_offset": emb.file_offset,
            "size": emb.size,
        }
        try:
            rec["parsed"] = parse_msft_typelib(emb.data).to_dict()
        except ValueError as exc:
            rec["parse_error"] = str(exc)
        out.append(rec)
    return out


def write_pe_typelibs(
    buf: bytes,
    dest: Path,
    *,
    stem: str,
    overwrite: bool = False,
    protected_paths: tuple[Path, ...] = (),
) -> list[dict]:
    """Write embedded PE TYPELIB resource(s) to an explicit separate file or directory.

    Does not touch an extracted application tree unless the caller explicitly points `dest` there.
    """
    embedded = extract_pe_typelibs(buf)
    if not embedded:
        return []

    dest = Path(dest)
    treat_as_dir = (dest.exists() and dest.is_dir()) or (len(embedded) > 1) or dest.suffix == ""
    protected = {path.resolve() for path in protected_paths}
    outputs = []
    for index in range(len(embedded)):
        # Resource names can contain directory separators. Keep them in metadata only.
        suffix = "" if len(embedded) == 1 else f"_{index + 1}"
        path = dest / f"{stem}{suffix}.tlb" if treat_as_dir else dest
        refuse_corpus_dest(path)
        if path.resolve() in protected or path.is_symlink() or path.is_dir():
            raise ValueError(f"type library output conflicts with input or extracted member: {path}")
        if path.exists() and not overwrite:
            raise FileExistsError(f"refusing to overwrite existing type library: {path}")
        outputs.append(path)

    written: list[dict] = []
    for emb, out_path in zip(embedded, outputs):
        out_path.parent.mkdir(parents=True, exist_ok=True)
        if overwrite:
            with tempfile.NamedTemporaryFile(dir=out_path.parent, delete=False) as tmp:
                tmp_path = Path(tmp.name)
                try:
                    tmp.write(emb.data)
                    tmp.close()
                    os.replace(tmp_path, out_path)
                finally:
                    tmp_path.unlink(missing_ok=True)
        else:
            with out_path.open("xb") as target:
                try:
                    target.write(emb.data)
                except OSError:
                    target.close()
                    out_path.unlink(missing_ok=True)
                    raise
        rec: dict = {
            "path": str(out_path),
            "resource_id": emb.resource_id,
            "language_id": emb.language_id,
            "file_offset": emb.file_offset,
            "size": emb.size,
        }
        try:
            rec["parsed"] = parse_msft_typelib(emb.data).to_dict()
        except ValueError as exc:
            rec["parse_error"] = str(exc)
        written.append(rec)
    return written


_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_DEFINE_CLASS_OLEPUBLIC_RE = re.compile(
    r"^\s*DEFINE\s+CLASS\s+([A-Za-z_][A-Za-z0-9_]*)\s+AS\s+.*\bOLEPUBLIC\b",
    re.IGNORECASE,
)
_DEFINE_CLASS_ANY_RE = re.compile(r"^\s*DEFINE\s+CLASS\s+", re.IGNORECASE)
_ENDDEFINE_RE = re.compile(r"^\s*ENDDEFINE\b", re.IGNORECASE)
_TEXT_START_RE = re.compile(r"^\s*TEXT\b", re.IGNORECASE)
_ENDTEXT_RE = re.compile(r"^\s*ENDTEXT\b", re.IGNORECASE)
_PROC_HEADER_RE = re.compile(
    r"^(\s*)(?:(PUBLIC|PROTECTED|HIDDEN)\s+)?(PROCEDURE|FUNCTION)\s+([A-Za-z_][A-Za-z0-9_]*)(.*)$",
    re.IGNORECASE,
)
_INLINE_PARAMS_RE = re.compile(r"^\s*\(([^)]*)\)")
_LPARAM_RE = re.compile(r"^\s*LPARAMETERS?\s+(.+)$", re.IGNORECASE)
_PROP_ASSIGN_RE = re.compile(r"^(\s*)([A-Za-z_][A-Za-z0-9_]*)(\s*=.*)$")


def _quote_vfp_helpstring(text: str) -> str:
    if len(text) > 255 or any(ch in text for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"unsupported COM HELPSTRING literal: {text!r}")
    if '"' not in text:
        return f'"{text}"'
    if "'" not in text:
        return f"'{text}'"
    if "[" not in text and "]" not in text:
        return f"[{text}]"
    raise ValueError(f"COM HELPSTRING contains all VFP string delimiters: {text!r}")


def load_typelib_info(path: Path) -> TypeLibInfo:
    """Load and statically parse an explicit .tlb file or PE binary containing an embedded TYPELIB.

    Never guesses sidecar paths; rejects missing, corrupt, or ambiguous inputs clearly.
    """
    path = Path(path)
    buf = path.read_bytes()
    if buf[:4] == b"MSFT":
        return parse_msft_typelib(buf)
    embedded = extract_pe_typelibs(buf)
    if not embedded:
        raise ValueError(f"no MSFT type library or embedded PE TYPELIB resource found in {path}")
    if len(embedded) > 1:
        raise ValueError(
            f"multiple ({len(embedded)}) embedded PE TYPELIB resources in {path}; "
            "extract the target .tlb explicitly first"
        )
    return parse_msft_typelib(embedded[0].data)


def server_project_name(tlb_info: TypeLibInfo, fallback: str) -> str:
    """Derive VFP ServerProject name from TypeLib metadata."""
    lib_name = tlb_info.library_name or fallback
    helpstring = tlb_info.helpstring or ""
    for suffix in (" Type Library", "Type Library"):
        if helpstring.endswith(suffix) and len(helpstring) > len(suffix):
            cand = helpstring[: -len(suffix)].strip()
            if cand and _IDENT_RE.match(cand):
                return cand
    return lib_name


def find_olepublic_classes(tree: Path, *, name_codec: str = "cp1252") -> dict[str, str]:
    """Scan .prg/.PRG files under `tree` and map lowercase OLEPUBLIC class name -> relative posix path.

    Ignores literal TEXT...ENDTEXT blocks, matches .prg extensions case-insensitively,
    and refuses symlinks or paths resolving outside `tree`.
    """
    tree = Path(tree)
    tree_resolved = tree.resolve()
    found: dict[str, str] = {}
    for p in sorted(tree.rglob("*")):
        if p.suffix.lower() != ".prg":
            continue
        if p.is_symlink():
            raise ValueError(f"refusing symlinked program source inside recovery tree: {p}")
        if not p.is_file():
            continue
        if not p.resolve().is_relative_to(tree_resolved):
            raise ValueError(f"program source escapes recovery tree: {p}")
        text = p.read_bytes().decode(name_codec, "replace")
        rel = p.relative_to(tree).as_posix()
        in_text = False
        for line in text.splitlines():
            if in_text:
                if _ENDTEXT_RE.match(line):
                    in_text = False
                continue
            if _TEXT_START_RE.match(line):
                in_text = True
                continue
            m = _DEFINE_CLASS_OLEPUBLIC_RE.match(line)
            if not m:
                continue
            key = m.group(1).lower()
            if key in found and found[key] != rel:
                raise ValueError(
                    f"duplicate OLEPUBLIC class {m.group(1)!r} in {found[key]!r} and {rel!r}"
                )
            found[key] = rel
    return found


def vfp_method_declaration(sig: MethodSignature, *, proc_keyword: str = "PROCEDURE") -> str:
    """Render a VFP9 COM-visible PROCEDURE/FUNCTION signature line from an MSFT FuncDesc.

    Supports only proven VFP9 COM parameter/return VT_* shapes and raises ValueError on
    any unsupported signature so callers never silently emit wrong COM ABI metadata.
    """
    if sig.invkind != "FUNC":
        raise ValueError(f"unsupported COM member invoke kind {sig.invkind!r} on {sig.name!r}")
    if not sig.name or not _IDENT_RE.match(sig.name):
        raise ValueError(f"invalid COM method identifier: {sig.name!r}")
    if sig.ret_type != "VT_HRESULT":
        raise ValueError(
            f"unsupported COM method return wrapper {sig.ret_type!r} on {sig.name!r} (expected VT_HRESULT)"
        )

    params = list(sig.params)
    ret_annotation = "AS VOID"
    if params and "retval" in params[-1].flags:
        rv = params.pop()
        if "out" not in rv.flags or not rv.vt_type.startswith("*"):
            raise ValueError(
                f"unsupported COM retval parameter {rv.vt_type!r} {rv.flags!r} on {sig.name!r}"
            )
        base_vt = rv.vt_type[1:]
        vfp_ret = _VFP_SCALAR_TYPES.get(base_vt)
        if vfp_ret is None:
            raise ValueError(f"unsupported COM return type {rv.vt_type!r} on {sig.name!r}")
        ret_annotation = f"AS {vfp_ret}"

    rendered_params: list[str] = []
    all_untyped_variant = True
    for p in params:
        if "retval" in p.flags:
            raise ValueError(f"non-trailing retval parameter on COM method {sig.name!r}")
        if not p.name or not _IDENT_RE.match(p.name):
            raise ValueError(f"invalid COM parameter identifier {p.name!r} on {sig.name!r}")
        fl_set = set(p.flags)
        if p.vt_type == "*VT_VARIANT" and fl_set == {"in", "out"}:
            rendered_params.append(p.name)
            continue
        all_untyped_variant = False
        if fl_set == {"in"}:
            vfp_t = _VFP_SCALAR_TYPES.get(p.vt_type)
            if vfp_t is None:
                raise ValueError(
                    f"unsupported COM [in] parameter type {p.vt_type!r} for {p.name!r} on {sig.name!r}"
                )
            rendered_params.append(f"{p.name} AS {vfp_t}")
        elif fl_set == {"in", "out"} and p.vt_type.startswith("*"):
            vfp_t = _VFP_SCALAR_TYPES.get(p.vt_type[1:])
            if vfp_t is None:
                raise ValueError(
                    f"unsupported COM [in,out] parameter type {p.vt_type!r} for {p.name!r} on {sig.name!r}"
                )
            rendered_params.append(f"{p.name} AS {vfp_t} @")
        else:
            raise ValueError(
                f"unsupported COM parameter {p.name!r} type={p.vt_type!r} flags={p.flags!r} on {sig.name!r}"
            )

    kw = proc_keyword.upper()
    if all_untyped_variant and ret_annotation == "AS VARIANT" and rendered_params:
        decl = f"{kw} {sig.name}({', '.join(rendered_params)})"
    else:
        decl = f"{kw} {sig.name}({', '.join(rendered_params)}) {ret_annotation}"
    if sig.helpstring:
        decl = f"{decl} HELPSTRING {_quote_vfp_helpstring(sig.helpstring)}"
    return decl


def _parse_lparam_names(text: str) -> list[str]:
    names: list[str] = []
    for part in text.split(","):
        tok = part.strip()
        if not tok:
            continue
        ident = tok.split()[0].lstrip("@")
        names.append(ident.lower())
    return names


def apply_typelib_signatures_to_prg(source: str, tlb_info: TypeLibInfo) -> tuple[str, list[dict]]:
    """Rewrite COM-visible PROCEDURE/FUNCTION headers in OLEPUBLIC classes using static TypeLib FuncDescs.

    Returns (updated_crlf_source, list_of_applied_rewrites). Fails clearly with ValueError on any
    unsupported COM member signature or parameter-list mismatch against an existing LPARAMETERS line.
    """
    by_class: dict[str, dict[str, MethodSignature]] = {}
    props_by_class: dict[str, dict[str, str]] = {}
    ti_by_name = {(ti.name or "").lower(): ti for ti in tlb_info.typeinfos if ti.kind != "TKIND_COCLASS"}
    for ti in tlb_info.typeinfos:
        if ti.kind != "TKIND_COCLASS" or not ti.name or not ti.impl_targets:
            continue
        primary = ti_by_name.get(ti.impl_targets[0].lower())
        if primary is None:
            continue
        funcs: dict[str, MethodSignature] = {}
        props: dict[str, str] = {}
        for m in primary.methods_detail:
            if m.invkind == "FUNC" and m.name:
                funcs[m.name.lower()] = m
            elif m.invkind in ("PROPGET", "PROPPUT", "PROPPUTREF") and m.name:
                props.setdefault(m.name.lower(), m.name)
        by_class[ti.name.lower()] = funcs
        props_by_class[ti.name.lower()] = props

    lines = source.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    out: list[str] = []
    applied: list[dict] = []
    cur_class: str | None = None
    in_class_header = False
    in_text = False
    i = 0
    while i < len(lines):
        line = lines[i]
        if in_text:
            out.append(line)
            if _ENDTEXT_RE.match(line):
                in_text = False
            i += 1
            continue
        if _TEXT_START_RE.match(line):
            in_text = True
            out.append(line)
            i += 1
            continue

        m_ole = _DEFINE_CLASS_OLEPUBLIC_RE.match(line)
        if m_ole:
            cname = m_ole.group(1).lower()
            cur_class = cname if cname in by_class else None
            in_class_header = cur_class is not None
            out.append(line)
            i += 1
            continue
        if _DEFINE_CLASS_ANY_RE.match(line):
            cur_class = None
            in_class_header = False
            out.append(line)
            i += 1
            continue
        if _ENDDEFINE_RE.match(line):
            cur_class = None
            in_class_header = False
            out.append(line)
            i += 1
            continue

        if cur_class is not None:
            m_proc = _PROC_HEADER_RE.match(line)
            if m_proc:
                in_class_header = False
                indent, vis, kw, pname, tail = m_proc.groups()
                vis_up = vis.upper() if vis else None
                if vis_up in (None, "PUBLIC") and pname.lower() in by_class[cur_class]:
                    sig = by_class[cur_class][pname.lower()]
                    decl = vfp_method_declaration(sig, proc_keyword=kw)
                    if vis_up == "PUBLIC":
                        decl = f"PUBLIC {decl}"
                    expected_params = [
                        (p.name or "").lower() for p in sig.params if "retval" not in p.flags
                    ]
                    m_inline = _INLINE_PARAMS_RE.match(tail)
                    inline_names = _parse_lparam_names(m_inline.group(1)) if m_inline else None
                    # Check whether the immediately-following non-empty line is a matching LPARAMETERS
                    next_idx = i + 1
                    while next_idx < len(lines) and lines[next_idx].strip() == "":
                        next_idx += 1
                    stripped_lparam = False
                    if next_idx < len(lines):
                        m_lp = _LPARAM_RE.match(lines[next_idx])
                        if m_lp:
                            lp_names = _parse_lparam_names(m_lp.group(1))
                            if lp_names != expected_params:
                                raise ValueError(
                                    f"parameter mismatch on {cur_class}.{pname}: "
                                    f"LPARAMETERS has {lp_names}, type library expects {expected_params}"
                                )
                            stripped_lparam = True
                    if not stripped_lparam:
                        if inline_names is not None:
                            if inline_names != expected_params:
                                raise ValueError(
                                    f"parameter mismatch on {cur_class}.{pname}: "
                                    f"signature has {inline_names}, type library expects {expected_params}"
                                )
                        elif expected_params:
                            raise ValueError(
                                f"missing LPARAMETERS for {cur_class}.{pname} "
                                f"(type library expects {expected_params})"
                            )
                    out.append(f"{indent}{decl}")
                    applied.append(
                        {
                            "class": cur_class,
                            "method": sig.name,
                            "dispid": sig.dispid,
                            "declaration": decl,
                        }
                    )
                    if stripped_lparam:
                        i = next_idx + 1
                    else:
                        i += 1
                    continue
            elif in_class_header:
                m_prop = _PROP_ASSIGN_RE.match(line)
                if m_prop:
                    indent, prop_ident, rest_assign = m_prop.groups()
                    canonical = props_by_class[cur_class].get(prop_ident.lower())
                    if canonical is not None and canonical != prop_ident:
                        out.append(f"{indent}{canonical}{rest_assign}")
                        applied.append(
                            {
                                "class": cur_class,
                                "property": canonical,
                                "previous": prop_ident,
                            }
                        )
                        i += 1
                        continue

        out.append(line)
        i += 1

    return "\r\n".join(out), applied


def format_pjx_com_reserved2(
    tlb_info: TypeLibInfo,
    *,
    dll_path: str,
    class_to_srcpath: dict[str, str],
    codec: str = "cp1252",
) -> str:
    """Format a VFP9 PJX header RESERVED2 COM server identity record from static TypeLib metadata.

    Preserves LIBID, library/ServerProject names, helpstring, and every CoClass CLSID + interface IID.
    """
    coclasses = sorted(tlb_info.coclasses(), key=lambda c: (c["name"] or "").lower())
    if not coclasses:
        raise ValueError("type library defines no TKIND_COCLASS entries")
    if not tlb_info.library_guid:
        raise ValueError("type library is missing its library GUID (LIBID)")

    lib_name = tlb_info.library_name or Path(dll_path).stem
    srv_proj = server_project_name(tlb_info, lib_name)
    helpstring = tlb_info.helpstring or f"{srv_proj} Type Library"

    def field(value: str) -> str:
        size = len(value.encode(codec))
        if size > 9999:
            raise ValueError("COM project metadata field exceeds the native four-digit length")
        return f"{size:4d}{value}"

    parts = [
        f"{4:4d}{103:4d}{4:4d}{len(coclasses):4d}",
        field(dll_path),
        field(lib_name),
        field(srv_proj),
        field(helpstring),
        f"{4:4d}{116:4d}",
        field(tlb_info.library_guid),
    ]
    for cc in coclasses:
        cname = cc["name"] or ""
        if not cname or not cc.get("clsid") or not cc.get("iid"):
            raise ValueError(f"COM CoClass {cname!r} is missing required CLSID or default interface IID")
        srcpath = class_to_srcpath.get(cname.lower())
        if not srcpath:
            raise ValueError(f"COM CoClass {cname!r} has no matching OLEPUBLIC .prg in project tree")
        progid = f"{srv_proj}.{cname}"
        parts.append("   10")
        parts.append(field(progid))
        parts.append(field(progid))
        parts.append(field(""))
        parts.append(field(cname))
        parts.append(field(srcpath))
        parts.append("   12")
        parts.append(field(cc["clsid"]))
        parts.append(field(cc["iid"]))
    return "".join(parts)
