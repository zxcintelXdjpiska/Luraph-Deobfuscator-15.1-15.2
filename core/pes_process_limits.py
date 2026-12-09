"""Inherit per-process address-space bounds on POSIX; Windows uses Job Objects."""
import os


def apply():
    value = os.environ.get("DEOB_MEMORY_MIB")
    if not value or os.name == "nt":
        return
    import resource
    mib = int(value)
    if not 128 <= mib <= 4096:
        raise ValueError("invalid analysis memory limit")
    cap = mib * 1024 * 1024
    _, hard = resource.getrlimit(resource.RLIMIT_AS)
    if hard != resource.RLIM_INFINITY:
        cap = min(cap, hard)
    resource.setrlimit(resource.RLIMIT_AS, (cap, cap))
