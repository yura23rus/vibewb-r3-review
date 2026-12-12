#!/usr/bin/env python3
"""Disposable incremental file backup used by the systemd backend test."""
import os,sys,time
from pathlib import Path
source,target=map(Path,sys.argv[1:])
with source.open('rb') as src,target.open('xb') as out:
    while True:
        data=src.read(65536)
        if not data:break
        out.write(data);out.flush();os.fsync(out.fileno());time.sleep(.03)
