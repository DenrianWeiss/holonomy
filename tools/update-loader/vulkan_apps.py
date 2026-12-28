"""Static inventory. Never run an app or extract a member to a filesystem."""
import collections, io, json, os, re, subprocess, sys, zipfile
from pathlib import Path
from drivers import entries, chunks

stats = collections.Counter()
def scan(path, data, depth=0):
    if path.lower().endswith(('/libsquid.so','/squid.json')):
        print(path,'capture-component')
        stats['capture-component']+=1
    if data.startswith(b'\x7fELF'):
        stats['elf'] += 1
        tags = [s for s in ('vk_icdGetInstanceProcAddr','vk_icdNegotiateLoaderICDInterfaceVersion',
                'VK_LUNARG_direct_driver_loading','VK_DRIVER_FILES','VK_ICD_FILENAMES',
                'VK_ADD_DRIVER_FILES','libsquid.so','VK_LAYER_SQUID_Capture','libxengine.so','libxengine_inner.so','/dev/hvgr','/dev/dri/render','libvulkan.so','vkCreateInstance')
                if s.encode() in data]
        if 'vk_icdGetInstanceProcAddr' in tags or 'vkCreateInstance' in tags or b'vkGetInstanceProcAddr' in data:
            proc = subprocess.run([os.getenv('LLVM_NM','llvm-nm'),'-D','--defined-only','-'],
                                  input=data,capture_output=True)
            if proc.returncode:
                tags.append('unreadable-symbols')
            for s in ('vk_icdGetInstanceProcAddr','vkCreateInstance','vkGetInstanceProcAddr'):
                if re.search(rb'\b'+s.encode()+rb'(@\S*)?$',proc.stdout,re.M):
                    tags.append('exports-'+s)
        if b'HMS_XEG_' in data or 'libxengine.so' in tags or 'libxengine_inner.so' in tags:
            reader=os.getenv('LLVM_READELF','llvm-readelf')
            proc=subprocess.run([reader,'-W','-d','--dyn-syms','-'],input=data,capture_output=True)
            if proc.returncode:
                tags.append('unreadable-XEngine-deps')
            else:
                for lib in ('libxengine.so','libxengine_inner.so'):
                    if ('Shared library: ['+lib+']').encode() in proc.stdout:
                        tags.append('needs-'+lib)
                imports=set(re.findall(rb'\bUND\s+(HMS_XEG_\w+)',proc.stdout))
                if imports:
                    tags.append('imports-XEngine')
                    print(path,'XEngine-imports',*sorted(s.decode() for s in imports))
        if tags:
            print(path,*tags)
            stats.update(tags)
    elif path.lower().endswith('.json') and b'"ICD"' in data:
        print(path,'possible-manifest')
        stats['manifest'] += 1
    elif path.lower().endswith(('.hap','.hsp','.hqa','.app','.har','.apk','.zip','.apks')):
        if depth>=4:
            print(path,'depth-limit')
            stats['unknown']+=1
            return
        stats[f'archives-{depth}']+=1
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                budget=1024**3
                for m in z.infolist():
                    if m.is_dir():continue
                    member=path+'!'+m.filename
                    if m.file_size>256*1024**2 or m.file_size>budget:
                        print(member,'size-limit')
                        stats['unknown']+=1
                        continue
                    budget-=m.file_size
                    try:
                        scan(member,z.read(m),depth+1)
                    except (RuntimeError,zipfile.BadZipFile,NotImplementedError) as e:
                        print(member,str(e))
                        stats['unknown']+=1
        except zipfile.BadZipFile:
            print(path,'bad-zip')
            stats['unknown']+=1

if __name__=='__main__':
    base=Path(sys.argv[1])
    for path,entry in entries(base,'harmony.root'):
        ext=Path(path).suffix.lower()
        if ext in ('.hap','.hsp','.app','.apk','.har','.hqa'):
            stats[ext]+=1
            scan(path,b''.join(chunks(base,*entry)))
        elif ext in ('.so','.json') or '.so.' in path:
            scan(path,b''.join(chunks(base,*entry)))
    print(json.dumps(stats,sort_keys=True))
