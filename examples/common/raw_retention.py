# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Glowfly Identity Systems Co.,Ltd
"""Observation-only bounded raw segments; never blackbox storage or robot control.

Rotation is performed by the existing trusted observation process. Pre-created
replacement slots preserve a less-privileged planner's ownership without a new
privileged service. Existing states are not silently converted or deleted.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import threading
import time
import uuid
import queue
import shutil
import atexit

SEGMENT_BYTES=64*1024*1024
TOTAL_BYTES=1024*1024*1024
MAX_RECORD_BYTES=65536
ROLE=re.compile(r'[a-z][a-z0-9_-]{0,47}\Z')
class RetentionError(RuntimeError):pass


def _lock(fd, deadline=None):
    # Advisory locks are not scheduling deadlines. Refuse instead of waiting
    # indefinitely behind a stopped writer/manager; caller records unavailability.
    deadline=time.monotonic()+.2 if deadline is None else deadline
    while True:
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);return
        except BlockingIOError:
            remaining=deadline-time.monotonic()
            if remaining<=0:raise RetentionError('RAW_LOCK_TIMEOUT')
            time.sleep(min(.001,remaining))


def _manifest(path, policy):
    state=_read(path)
    if not isinstance(state,dict) or state.get('schema_version')!=1 or state.get('policy_id')!=policy['policy_id']:
        raise RetentionError('RAW_MANIFEST_INVALID')
    archives=state.get('archives');slots=state.get('next_slot')
    if (not isinstance(archives,list) or len(archives)>128 or not isinstance(slots,dict)
        or set(slots)!=set(policy['roles']) or any(type(v) is not int or not 0<=v<=128 for v in slots.values())
        or state.get('status') not in ('READY','LIMIT_REACHED') or 'pending' not in state):
        raise RetentionError('RAW_MANIFEST_INVALID')
    pending=state['pending']
    if pending is not None and not isinstance(pending,dict):raise RetentionError('RAW_MANIFEST_INVALID')
    generations=set()
    for entry in archives+([pending] if pending is not None else []):
        if not isinstance(entry,dict):raise RetentionError('RAW_MANIFEST_INVALID')
        role=entry.get('role');gen=entry.get('generation');size=entry.get('bytes')
        if (not isinstance(role,str) or role not in policy['roles'] or not isinstance(gen,str) or not re.fullmatch('[0-9a-f]{32}',gen)
            or gen in generations or entry.get('name')!=role+'.'+gen+'.jsonl'
            or type(size) is not int or not 0<size<=policy['segment_bytes']):raise RetentionError('RAW_MANIFEST_INVALID')
        generations.add(gen)
        digest=entry.get('sha256')
        if digest is not None and (not isinstance(digest,str) or not re.fullmatch('[0-9a-f]{64}',digest)):
            raise RetentionError('RAW_MANIFEST_INVALID')
        if entry is pending:
            if entry.get('slot')!=role+'-'+str(slots[role])+'.empty':raise RetentionError('RAW_MANIFEST_INVALID')
            for key in ('old_identity','new_identity'):
                identity=entry.get(key)
                if not isinstance(identity,list) or len(identity)!=2 or any(type(v) is not int or v<0 for v in identity):
                    raise RetentionError('RAW_MANIFEST_INVALID')
    if sum(e['bytes'] for e in archives)>policy['archive_budget_bytes']:raise RetentionError('RAW_MANIFEST_INVALID')
    return state


def _read(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):raise RetentionError('RAW_METADATA_TYPE')
        raw=f.read(262145)
    if len(raw)>262144:raise RetentionError('RAW_METADATA_LIMIT')
    return json.loads(raw)


def _sync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


def _write(path,value):
    raw=(json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode()
    if len(raw)>262144:raise RetentionError('RAW_METADATA_LIMIT')
    fd,name=tempfile.mkstemp(prefix='.raw-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:os.fchmod(f.fileno(),0o644);f.write(raw);f.flush();os.fsync(f.fileno())
        os.replace(name,path);_sync_dir(path.parent)
    finally:
        if os.path.exists(name):os.unlink(name)


def policy(root):
    path=Path(root)/'raw-policy.json'
    if not path.exists():return None
    p=_read(path)
    if not isinstance(p,dict) or p.get('schema_version') not in (1,2) or p.get('automatic_delete') is not (p.get('schema_version')==2):raise RetentionError('RAW_POLICY_UNSUPPORTED')
    roles=p.get('roles');segment=p.get('segment_bytes');total=p.get('total_bytes')
    if not isinstance(roles,dict) or not 1<=len(roles)<=16 or any(not isinstance(r,str) or not ROLE.fullmatch(r) for r in roles):raise RetentionError('RAW_ROLES')
    if type(segment) is not int or not 1024*1024<=segment<=SEGMENT_BYTES:raise RetentionError('RAW_SEGMENT_LIMIT')
    if type(total) is not int or not (len(roles)*2 if p['schema_version']==2 else len(roles)+1)*segment<=total<=4*TOTAL_BYTES:raise RetentionError('RAW_TOTAL_LIMIT')
    if p.get('archive_budget_bytes')!=total-len(roles)*segment:raise RetentionError('RAW_BUDGET_RESERVATION')
    if type(p.get('manager_uid')) is not int or not 0<=p['manager_uid']<2**32:raise RetentionError('RAW_MANAGER_OWNER')
    if any(not isinstance(v,dict) or set(v)!={'uid','gid'} or any(type(n) is not int or not 0<=n<2**32 for n in v.values()) for v in roles.values()):raise RetentionError('RAW_OWNER')
    if p['schema_version']==1 and p['archive_budget_bytes']//(segment*9//10)+1>128:raise RetentionError('RAW_SLOT_LIMIT')
    return p


def initialize(root,owners,manager_uid=10001,manager_gid=10001,segment_bytes=SEGMENT_BYTES,total_bytes=TOTAL_BYTES,mode="preserve",history_bytes=512*1024*1024):
    """Called by the existing ownership preparer, BEFORE actors start."""
    if not 16*1024*1024<=history_bytes<=512*1024*1024:raise RetentionError('HISTORY_BUDGET')
    if mode not in ('continuous','preserve'):raise RetentionError('RECORDING_MODE_INVALID')
    root=Path(root)
    if mode=='continuous':return initialize_continuous(root,owners,manager_uid,manager_gid,segment_bytes,total_bytes,history_bytes)
    if root.is_symlink():raise RetentionError('RAW_ROOT_SYMLINK')
    root.mkdir(parents=True,exist_ok=True)
    if (root/'raw-policy.json').exists():
        existing=policy(root)
        if (existing['roles']!=owners or existing['manager_uid']!=manager_uid or
                existing['segment_bytes']!=segment_bytes or existing['total_bytes']!=total_bytes):
            raise RetentionError('RAW_POLICY_CHANGE_REQUIRES_MIGRATION')
        return existing
    if any(p.stat().st_size for p in root.glob('demo-*.jsonl')):raise RetentionError('EXISTING_RAW_REQUIRES_EXPLICIT_MIGRATION')
    if not owners or len(owners)>16 or any(not ROLE.fullmatch(r) for r in owners):raise RetentionError('RAW_ROLES')
    p=dict(schema_version=1,policy_id=uuid.uuid4().hex,roles=owners,manager_uid=manager_uid,
           segment_bytes=segment_bytes,total_bytes=total_bytes,archive_budget_bytes=total_bytes-len(owners)*segment_bytes,
           automatic_delete=False,history_bytes=history_bytes,scope='demo-<declared-role>.jsonl only; blackbox excluded')
    # Validate using the same bounds before creating ownership resources.
    if not 1024*1024<=segment_bytes<=SEGMENT_BYTES or not (len(owners)+1)*segment_bytes<=total_bytes<=4*TOTAL_BYTES:raise RetentionError('RAW_BUDGET')
    slots=p['archive_budget_bytes']//(segment_bytes*9//10)+1
    if slots>128:raise RetentionError('RAW_SLOT_LIMIT')
    archive=root/'raw-archive';pool=root/'raw-slots'
    for directory,mode in [(archive,0o755),(pool,0o700)]:
        directory.mkdir();directory.chmod(mode);os.chown(directory,manager_uid,manager_gid)
    slots=p['archive_budget_bytes']//(segment_bytes*9//10)+1
    state=dict(schema_version=1,policy_id=p['policy_id'],archives=[],next_slot={r:0 for r in owners},pending=None,status='READY')
    for role,owner in owners.items():
        if set(owner)!={'uid','gid'} or any(type(v) is not int or v<0 for v in owner.values()):raise RetentionError('RAW_OWNER')
        for target in [root/('demo-'+role+'.jsonl')]+[pool/(role+'-'+str(n)+'.empty') for n in range(slots)]:
            fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o644)
            try:
                if os.fstat(fd).st_size:raise RetentionError('RAW_SLOT_NOT_EMPTY')
                os.fchmod(fd,0o644);os.fchown(fd,owner['uid'],owner['gid'])
            finally:os.close(fd)
    for name,value in [('raw-policy.json',p),('raw-manifest.json',state)]:
        _write(root/name,value);os.chown(root/name,manager_uid,manager_gid)
    lock=root/'raw-archive.lock';fd=os.open(lock,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.fchown(fd,manager_uid,manager_gid);os.close(fd)
    statuses=root/'writer-status';statuses.mkdir(mode=0o755)
    for role,owner in owners.items():
        d=statuses/role;d.mkdir(mode=0o755);os.chown(d,owner['uid'],owner['gid'])
    _sync_dir(root)
    return p


class ObservationWriter:
    def __init__(self,path):
        self.path=Path(path);self.root=self.path.parent;self.policy=policy(self.root)
        name=self.path.name
        self.role=name[5:-6] if name.startswith('demo-') and name.endswith('.jsonl') else ''
        if not ROLE.fullmatch(self.role):raise RetentionError('RAW_ROLE_PATH')
        if self.policy and self.role not in self.policy['roles']:raise RetentionError('RAW_ROLE_NOT_DECLARED')
        if self.policy and self.policy['schema_version']==2:self.path=active_path(self.root,self.role)
    def append(self,event):
        raw=(json.dumps(event,allow_nan=False)+'\n').encode()
        if len(raw)>MAX_RECORD_BYTES:raise RetentionError('RAW_RECORD_TOO_LARGE')
        if self.policy and self.policy['schema_version']==2:return append_continuous(self,raw)
        deadline=time.monotonic()+.2
        while True:
            try:fd=os.open(self.path,os.O_WRONLY|os.O_APPEND|os.O_NOFOLLOW|os.O_NONBLOCK|(0 if self.policy else os.O_CREAT),0o644)
            except FileNotFoundError:
                if not self.policy or time.monotonic()>=deadline:raise
                time.sleep(.001);continue
            try:
                _lock(fd,deadline)
                st=os.fstat(fd);current=self.path.lstat()
                if (st.st_dev,st.st_ino)!=(current.st_dev,current.st_ino):continue
                if not stat.S_ISREG(st.st_mode):raise RetentionError('RAW_SOURCE_TYPE')
                if self.policy and st.st_size+len(raw)>self.policy['segment_bytes']:raise RetentionError('RAW_LIMIT_REACHED')
                os.fchmod(fd,0o644)
                offset=0
                while offset<len(raw):offset+=os.write(fd,raw[offset:])
                return
            finally:os.close(fd)


class RotationManager:
    def __init__(self,root):
        self.root=Path(root);self.policy=policy(root);self.stop=threading.Event();self.thread=None
        if self.policy and os.geteuid()!=self.policy['manager_uid']:raise RetentionError('RAW_MANAGER_OWNER')
    def _finish(self,state):
        pending=state['pending'];role=pending['role']
        active=self.root/('demo-'+role+'.jsonl');archive=self.root/'raw-archive'/pending['name'];slot=self.root/'raw-slots'/pending['slot']
        def ident(p):
            st=p.lstat()
            if not stat.S_ISREG(st.st_mode):raise RetentionError('RAW_RECOVERY_TYPE')
            return [st.st_dev,st.st_ino]
        if not archive.exists():
            if not active.exists() or ident(active)!=pending['old_identity'] or active.stat().st_size!=pending['bytes']:raise RetentionError('RAW_RECOVERY_REQUIRED')
            os.rename(active,archive)
        if archive.stat().st_size!=pending['bytes']:raise RetentionError('RAW_ARCHIVE_SIZE_CHANGED')
        if not active.exists():
            if not slot.exists() or ident(slot)!=pending['new_identity']:raise RetentionError('RAW_RECOVERY_REQUIRED')
            os.rename(slot,active)
        if ident(active)!=pending['new_identity']:raise RetentionError('RAW_RECOVERY_REQUIRED')
        _sync_dir(self.root/'raw-archive');_sync_dir(self.root)
        state['archives'].append({k:pending[k] for k in ('role','name','bytes','generation')})
        state['next_slot'][role]+=1;state['pending']=None;state['status']='READY'
        _write(self.root/'raw-manifest.json',state)
    def poll(self):
        if not self.policy or self.policy['schema_version']==2:return
        fd=os.open(self.root/'raw-archive.lock',os.O_RDWR|os.O_NOFOLLOW)
        try:
            _lock(fd)
            state=_manifest(self.root/'raw-manifest.json',self.policy)
            if state['policy_id']!=self.policy['policy_id']:raise RetentionError('RAW_POLICY_CHANGED')
            if state['pending']:
                # Serialize with a writer that survived the manager's failure.
                pending=state['pending']
                active=self.root/('demo-'+pending['role']+'.jsonl')
                archived=self.root/'raw-archive'/pending['name']
                source=archived if archived.exists() else active
                recovery_fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
                try:
                    _lock(recovery_fd)
                    self._finish(state)
                finally:os.close(recovery_fd)
            for role in self.policy['roles']:
                path=self.root/('demo-'+role+'.jsonl');data=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
                try:
                    _lock(data);st=os.fstat(data)
                    if st.st_size<self.policy['segment_bytes']*9//10:continue
                    if sum(a['bytes'] for a in state['archives'])+st.st_size>self.policy['archive_budget_bytes']:
                        if state['status']!='LIMIT_REACHED':state['status']='LIMIT_REACHED';_write(self.root/'raw-manifest.json',state)
                        continue
                    os.lseek(data,-1,os.SEEK_END)
                    if os.read(data,1)!=b'\n':raise RetentionError('RAW_PARTIAL_TAIL')
                    os.fsync(data)
                    number=state['next_slot'][role];slot=self.root/'raw-slots'/(role+'-'+str(number)+'.empty')
                    spare=slot.lstat()
                    if not stat.S_ISREG(spare.st_mode) or spare.st_size:raise RetentionError('RAW_SLOT_CHANGED')
                    gen=uuid.uuid4().hex
                    state['pending']=dict(role=role,name=role+'.'+gen+'.jsonl',generation=gen,slot=slot.name,
                        bytes=st.st_size,old_identity=[st.st_dev,st.st_ino],new_identity=[spare.st_dev,spare.st_ino])
                    _write(self.root/'raw-manifest.json',state);self._finish(state)
                finally:os.close(data)
        finally:os.close(fd)
        # Hash AFTER releasing append/rotation locks. This is observation work,
        # not a callback on the command path; never call a robot control API.
        for archive in state['archives']:
            if archive.get('sha256'):continue
            path=self.root/'raw-archive'/archive['name'];hasher=hashlib.sha256()
            rawfd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(rawfd,'rb') as f:
                before=os.fstat(f.fileno())
                for chunk in iter(lambda:f.read(1024*1024),b''):hasher.update(chunk)
                after=os.fstat(f.fileno())
            if (before.st_size,before.st_mtime_ns)!=(after.st_size,after.st_mtime_ns) or after.st_size!=archive['bytes']:raise RetentionError('RAW_ARCHIVE_CHANGED')
            fd=os.open(self.root/'raw-archive.lock',os.O_RDWR|os.O_NOFOLLOW)
            try:
                _lock(fd);latest=_manifest(self.root/'raw-manifest.json',self.policy)
                for entry in latest['archives']:
                    if entry['generation']==archive['generation']:entry['sha256']=hasher.hexdigest()
                _write(self.root/'raw-manifest.json',latest)
            finally:os.close(fd)
    def start(self):
        if not self.policy or self.policy['schema_version']==2:return self
        def run():
            backoff=.25
            while not self.stop.is_set():
                try:self.poll();backoff=.25
                except (OSError,ValueError,RetentionError) as e:
                    print('RAW_RETENTION_UNAVAILABLE:'+type(e).__name__,flush=True);backoff=min(30,max(1,backoff*2))
                self.stop.wait(backoff)
        self.thread=threading.Thread(target=run,name='raw-retention',daemon=True);self.thread.start();return self
    def close(self):
        self.stop.set()
        if self.thread:self.thread.join(2)

# DSR: continuous policies are explicit, new-state-only and role-owned.
def initialize_continuous(root,owners,uid,gid,segment,total,history):
    if root.is_symlink():raise RetentionError('RAW_ROOT_SYMLINK')
    root.mkdir(parents=True,exist_ok=True)
    if (root/'raw-policy.json').exists():
        p=policy(root)
        if p['schema_version']!=2 or p['roles']!=owners or p['total_bytes']!=total or p['segment_bytes']!=segment or p.get('history_bytes')!=history:
            raise RetentionError('RAW_POLICY_CHANGE_REQUIRES_MIGRATION')
        return p
    if any(p.stat().st_size for p in root.glob('demo-*.jsonl')) or (root/'streams').exists():raise RetentionError('EXISTING_RAW_REQUIRES_EXPLICIT_MIGRATION')
    if not owners or len(owners)>16 or any(not ROLE.fullmatch(r) for r in owners):raise RetentionError('RAW_ROLES')
    if not 1024*1024<=segment<=SEGMENT_BYTES or not len(owners)*2*segment<=total<=4*TOTAL_BYTES:raise RetentionError('RAW_BUDGET')
    if not 16*1024*1024<=history<=512*1024*1024:raise RetentionError('HISTORY_BUDGET')
    p=dict(schema_version=2,policy_id=uuid.uuid4().hex,roles=owners,manager_uid=uid,segment_bytes=segment,
           total_bytes=total,archive_budget_bytes=total-len(owners)*segment,automatic_delete=True,history_bytes=history,scope='role-owned observation streams only; blackbox excluded')
    streams=root/'streams';streams.mkdir(mode=0o755)
    for role,owner in owners.items():
        if set(owner)!={'uid','gid'} or any(type(n)is not int or n<0 for n in owner.values()):raise RetentionError('RAW_OWNER')
        directory=streams/role;directory.mkdir(mode=0o755)
        (directory/'archive').mkdir(mode=0o755)
        for name in ['demo-'+role+'.jsonl','writer.lock']:(directory/name).touch(mode=0o644)
        _write(directory/'manifest.json',dict(archives=[],pending_delete=[],deleted_files=0,deleted_bytes=0,first_deleted_at=None,last_deleted_at=None))
        for f in [directory,*directory.iterdir()]:os.chown(f,owner['uid'],owner['gid'])
    _write(root/'raw-policy.json',p);os.chown(root/'raw-policy.json',uid,gid)
    return p


def active_path(root,role):
    root=Path(root);p=policy(root)
    if p and p['schema_version']==2:
        if role not in p['roles']:raise RetentionError('RAW_ROLE_NOT_DECLARED')
        for d in [root,root/'streams',root/'streams'/role]:
            if d.is_symlink() or not d.is_dir():raise RetentionError('RAW_ROOT_SYMLINK')
        return root/'streams'/role/('demo-'+role+'.jsonl')
    return root/('demo-'+role+'.jsonl')


def observation_files(root,role):
    """Read side of the layout: the files that hold a role's observations now, oldest first.

    Continuous recording keeps the newest archived segment in front of the active file, so a reader that
    compares rows across a rotation still sees the rows written just before it. A role the continuous
    policy does not declare has no files. Without a policy, or with `preserve`, it is demo-<role>.jsonl."""
    root=Path(root)
    if not isinstance(role,str) or not ROLE.fullmatch(role):raise RetentionError('RAW_ROLE_PATH')
    p=policy(root)
    if not p or p['schema_version']!=2:return [root/('demo-'+role+'.jsonl')]
    if role not in p['roles']:return []
    active=active_path(root,role);m=stream_manifest(active.parent)
    names=[a['name'] for a in m['archives'][-1:]]
    pending=m.get('pending_rotation')
    # A rotation renames the active file before it lists the segment: between the two steps the segment is the pending one.
    if isinstance(pending,dict) and re.fullmatch('[0-9a-f]{32}\\.jsonl',str(pending.get('name',''))) and (active.parent/'archive'/pending['name']).is_file():
        names=[pending['name']]
    return [active.parent/'archive'/n for n in names]+[active]


def stream_manifest(directory):
    m=_read(directory/'manifest.json')
    if not isinstance(m,dict) or not isinstance(m.get('archives'),list) or len(m['archives'])>4096 or not isinstance(m.get('pending_delete'),list):raise RetentionError('RAW_MANIFEST_INVALID')
    for a in m['archives']+m['pending_delete']:
        if not isinstance(a,dict) or not re.fullmatch('[0-9a-f]{32}\\.jsonl',str(a.get('name',''))) or type(a.get('bytes'))is not int or not 0<a['bytes']<=SEGMENT_BYTES:raise RetentionError('RAW_MANIFEST_INVALID')
    return m


def append_continuous(writer,raw):
    directory=writer.path.parent;p=writer.policy
    for d in [directory,directory/'archive']:
        if d.is_symlink() or not d.is_dir():raise RetentionError('RAW_ROOT_SYMLINK')
    lock=os.open(directory/'writer.lock',os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(lock).st_mode):raise RetentionError('RAW_SOURCE_TYPE')
        _lock(lock);m=stream_manifest(directory)
        pending=m.get('pending_rotation')
        if pending:
            if not re.fullmatch('[0-9a-f]{32}\\.jsonl',str(pending.get('name',''))):raise RetentionError('RAW_MANIFEST_INVALID')
            target=directory/'archive'/pending['name']
            if not target.exists():
                if writer.path.is_symlink() or hashlib.sha256(writer.path.read_bytes()).hexdigest()!=pending['sha256']:raise RetentionError('RAW_RECOVERY_REQUIRED')
                os.rename(writer.path,target)
            if target.is_symlink() or target.stat().st_size!=pending['bytes'] or hashlib.sha256(target.read_bytes()).hexdigest()!=pending['sha256']:raise RetentionError('RAW_RECOVERY_REQUIRED')
            if not writer.path.exists():
                newfd=os.open(writer.path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644);os.close(newfd)
            m['archives'].append(pending);m['pending_rotation']=None;_write(directory/'manifest.json',m)

        # Pending deletion is recorded before unlink. A restart finishes only these exact names.
        for a in m['pending_delete']:
            target=directory/'archive'/a['name']
            if target.exists():
                lease=os.open(target,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
                try:
                    if not stat.S_ISREG(os.fstat(lease).st_mode):raise RetentionError('RAW_SOURCE_TYPE')
                    try:fcntl.flock(lease,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    except BlockingIOError:raise RetentionError('RAW_READER_BUSY')
                    target.unlink();_sync_dir(directory/'archive')
                finally:os.close(lease)
            m['deleted_files']+=1;m['deleted_bytes']+=a['bytes']
            m['first_deleted_at']=m['first_deleted_at'] or time.time();m['last_deleted_at']=time.time()
        if m['pending_delete']:
            m['pending_delete']=[];_write(directory/'manifest.json',m)
        fd=os.open(writer.path,os.O_WRONLY|os.O_APPEND|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o644)
        try:
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):raise RetentionError('RAW_SOURCE_TYPE')
            if st.st_size+len(raw)>p['segment_bytes']:
                # Reserve a full fresh active segment. Reclamation never touches arbitrary paths.
                budget=p['total_bytes']//len(p['roles'])-p['segment_bytes']
                while sum(a['bytes'] for a in m['archives'])+st.st_size>budget:
                    victim=None;lease=None
                    for a in m['archives']:
                        target=directory/'archive'/a['name']
                        lease=os.open(target,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
                        try:
                            if not stat.S_ISREG(os.fstat(lease).st_mode):raise RetentionError('RAW_SOURCE_TYPE')
                            fcntl.flock(lease,fcntl.LOCK_EX|fcntl.LOCK_NB);victim=a;break
                        except BlockingIOError:os.close(lease);lease=None
                    if victim is None:raise RetentionError('RAW_LIMIT_REACHED')
                    try:
                        m['archives'].remove(victim);m['pending_delete']=[victim]
                        _write(directory/'manifest.json',m)
                        (directory/'archive'/victim['name']).unlink();_sync_dir(directory/'archive')
                        m['deleted_files']+=1;m['deleted_bytes']+=victim['bytes']
                        m['first_deleted_at']=m['first_deleted_at'] or time.time();m['last_deleted_at']=time.time()
                        m['pending_delete']=[];_write(directory/'manifest.json',m)
                    finally:os.close(lease)
                os.fsync(fd);name=uuid.uuid4().hex+'.jsonl';target=directory/'archive'/name
                # The descriptor records a recoverable rotation before the rename.
                entry=dict(name=name,bytes=st.st_size,sha256=hashlib.sha256(writer.path.read_bytes()).hexdigest(),at=time.time())
                m['pending_rotation']=entry;_write(directory/'manifest.json',m)
                os.rename(writer.path,target);_sync_dir(directory/'archive');_sync_dir(directory)
                os.close(fd);fd=None
                fd=os.open(writer.path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
                m['archives'].append(entry);m['pending_rotation']=None;_write(directory/'manifest.json',m)
            offset=0
            while offset<len(raw):offset+=os.write(fd,raw[offset:])
        finally:
            if fd is not None:os.close(fd)
    finally:os.close(lock)


class AsyncObservationWriter:
    """Best-effort demo observations only. Never use for an authorization journal."""
    def __init__(self,path):
        self.writer=ObservationWriter(path);self.queue=queue.Queue(maxsize=256)
        self.lock=threading.Lock();self.stop=threading.Event();self.session=uuid.uuid4().hex
        self.counts=dict(accepted=0,written=0,dropped=0,last_error=None,first_loss=None,last_loss=None,last_write=None)
        self.thread=threading.Thread(target=self._run,name='demo-observation-writer',daemon=True);self.thread.start()
        atexit.register(self.close)
    def _drop(self,error):
        with self.lock:
            self.counts['dropped']+=1;self.counts['last_error']=error
            self.counts['first_loss']=self.counts['first_loss'] or time.time();self.counts['last_loss']=time.time()
    def append(self,event):
        try:
            encoded=json.dumps(event,allow_nan=False)
            if len(encoded.encode())>MAX_RECORD_BYTES-1:raise ValueError('RAW_RECORD_TOO_LARGE')
            if self.stop.is_set():raise ValueError('WRITER_CLOSED')
            self.queue.put_nowait(encoded)
            with self.lock:self.counts['accepted']+=1
        except queue.Full:self._drop('RAW_QUEUE_FULL')
        except (ValueError,TypeError):self._drop('RAW_RECORD_INVALID')
    def snapshot(self):
        with self.lock:return dict(self.counts,queued=self.queue.qsize(),session=self.session,at=time.time())
    def _status(self):
        directory=self.writer.path.parent if self.writer.policy and self.writer.policy['schema_version']==2 else self.writer.root/'writer-status'/self.writer.role
        p=directory/('writer-'+self.writer.role+'.json')
        try:_write(p,self.snapshot())
        except (OSError,ValueError):pass  # UI treats stale/missing status as UNKNOWN, not zero loss.
    def _run(self):
        status_at=0
        while not self.stop.is_set() or not self.queue.empty():
            try:encoded=self.queue.get(timeout=.1)
            except queue.Empty:encoded=None
            if encoded is not None:
                try:
                    self.writer.append(json.loads(encoded))
                    with self.lock:self.counts['written']+=1;self.counts['last_write']=time.time()
                except Exception as e:self._drop(str(e)[:160] or type(e).__name__)
                finally:self.queue.task_done()
            if time.monotonic()-status_at>=1:self._status();status_at=time.monotonic()
        self._status()
    def flush(self,timeout=2):
        end=time.monotonic()+timeout
        while self.queue.unfinished_tasks and time.monotonic()<end:time.sleep(.005)
        return not self.queue.unfinished_tasks
    def close(self):
        self.stop.set()
        if self.thread is not threading.current_thread():self.thread.join(2)


def storage_snapshot(root):
    root=Path(root);p=policy(root);files=[];deleted=0;roles=[]
    if p:
        for role in p['roles']:
            active=active_path(root,role);directory=active.parent
            paths=[active];m={}
            if p['schema_version']==2:
                m=stream_manifest(directory);deleted+=m['deleted_files']
                paths += [directory/'archive'/a['name'] for a in m['archives']+m.get('pending_delete',[])]
                if m.get('pending_rotation'):raise RetentionError('RAW_ROTATION_PENDING')
            else:
                m=_manifest(root/'raw-manifest.json',p)
                paths += [root/'raw-archive'/a['name'] for a in m['archives'] if a['role']==role]
            used=0
            for f in paths:
                st=f.lstat()
                if not stat.S_ISREG(st.st_mode):raise RetentionError('RAW_SOURCE_TYPE')
                size=st.st_size;used+=size
                files.append(dict(name=str(f.relative_to(root)),role=role,bytes=size,kind='active' if f==active else 'archive'))
            status_dir=directory if p['schema_version']==2 else root/'writer-status'/role
            try:status=_read(status_dir/('writer-'+role+'.json'))
            except (OSError,ValueError):status=None
            roles.append(dict(role=role,used_bytes=used,limit_bytes=p['total_bytes']//len(p['roles']) if p['schema_version']==2 else None,
                active_bytes=active.stat().st_size,segment_bytes=p['segment_bytes'],writer=status,
                writer_status='CURRENT' if status and time.time()-status.get('at',0)<5 else 'UNKNOWN_OR_STALE',  # wall-clock: freshness of a status stamp written by the writer process
                deleted_files=m.get('deleted_files',0),first_deleted_at=m.get('first_deleted_at'),last_deleted_at=m.get('last_deleted_at')))
    used=sum(f['bytes'] for f in files);limit=p['total_bytes'] if p else None
    db=root.parent/'console-history.sqlite3';history=sum(f.stat().st_size for f in [db,db.with_name(db.name+'-wal')] if f.exists())
    state=root.parent.parent;total=0;count=0;complete=True;deadline=time.monotonic()+.5
    for directory,dirs,names in os.walk(state,followlinks=False):
        dirs[:]=[d for d in dirs if not (Path(directory)/d).is_symlink()]
        for name in names:
            count+=1
            if count>10000 or time.monotonic()>deadline:complete=False;break
            try:
                st=(Path(directory)/name).lstat()
                if stat.S_ISREG(st.st_mode):total+=st.st_size
            except OSError:complete=False
        if not complete:break
    return dict(at=time.time(),state_path=str(state.resolve()),mode='continuous' if p and p['schema_version']==2 else ('preserve' if p else 'unconfigured'),
        raw=dict(used_bytes=used if p else None,limit_bytes=limit,remaining_bytes=max(0,limit-used) if limit else None,
                 used_pct=used/limit*100 if limit else None,remaining_pct=max(0,1-used/limit)*100 if limit else None,files=files,roles=roles,deleted_files=deleted),
        history=dict(used_bytes=history,limit_bytes=p.get('history_bytes',512*1024*1024) if p else 512*1024*1024),
        state_bytes=total if complete else None,state_scan_complete=complete,disk_free_bytes=shutil.disk_usage(state).free)


def add_recording_arguments(parser):
    parser.add_argument('--recording-mode',choices=['continuous','preserve'],default='continuous')
    parser.add_argument('--raw-budget-mib',type=raw_budget_mib,default=1024)
    parser.add_argument('--history-budget-mib',type=history_budget_mib,default=512)


def configure_recording(state,args):
    if not 512<=args.raw_budget_mib<=4096 or not 16<=args.history_budget_mib<=512:raise ValueError('RECORDING_BUDGET_INVALID: raw 512..4096 MiB; history 16..512 MiB')
    state=Path(state);state.mkdir(parents=True,exist_ok=True)
    path=state/'recording-config.json'
    if path.exists():raise ValueError('RECORDING_POLICY_ALREADY_EXISTS')
    _write(path,dict(mode=args.recording_mode,total_bytes=args.raw_budget_mib*1024*1024,history_bytes=args.history_budget_mib*1024*1024))


def recording_options(root):
    path=Path(root).parent.parent/'recording-config.json'
    if not path.exists():return {}
    c=_read(path)
    if set(c)!={'mode','total_bytes','history_bytes'}:raise RetentionError('RECORDING_CONFIG_INVALID')
    return c


def default_state(kind):
    parent=Path.home()/'PAIL-runs';parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=kind+'-',dir=parent))

def raw_budget_mib(value):
    n=int(value)
    if not 512<=n<=4096:raise ValueError('raw budget must be 512..4096 MiB')
    return n

def history_budget_mib(value):
    n=int(value)
    if not 16<=n<=512:raise ValueError('history budget must be 16..512 MiB')
    return n
