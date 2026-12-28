// SPDX-License-Identifier: GPL-2.0-only
// OpenHarmony HDF loads a second OpenMAX IL core in addition to the vendor
// core. Software components consume linear CPU buffers, never opaque handles.
#include <OMX_Component.h>
#include <codec_omx_ext.h>
#include "../codec/encoder.h"
#include <atomic>
#include <algorithm>
#include <condition_variable>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <pthread.h>
#include <new>
#include <vector>
#include <cerrno>
#include <cstdio>

namespace {
using Error = OMX_ERRORTYPE;
using Header = OMX_BUFFERHEADERTYPE;
using Port = OMX_PARAM_PORTDEFINITIONTYPE;
using Lock = std::unique_lock<std::mutex>;
constexpr Error ok = OMX_ErrorNone, bad = OMX_ErrorBadParameter;
constexpr unsigned hevc = CODEC_OMX_VIDEO_CodingHEVC;
constexpr unsigned input = 0, output = 1;
const char *names[] = {"OMX.flinux.video.encoder.avc", "OMX.flinux.video.encoder.hevc"};
const char *roles[] = {"video_encoder.avc", "video_encoder.hevc"};
std::atomic<bool> busy[2]{};
int lookup(const char *key, const char **list) {
    for (int n = 0; key && n < 2; ++n)
        if (!strcmp(key, list[n])) return n;
    return -1;
}
template<class T> void init(T &s) {
    s = {};
    s.nSize = sizeof s;
    s.nVersion.nVersion = 0x00000101;
}
struct Buffer {
    Header header;
    std::unique_ptr<OMX_U8[]> memory;
    OMX_U8 *base = nullptr;
    OMX_U32 capacity = 0;
    bool queued = false;
};
struct Encoder {
    OMX_COMPONENTTYPE api;
    OMX_CALLBACKTYPE callbacks;
    OMX_PTR app;
    unsigned index;
    Port ports[2];
    std::mutex mutex;
    std::condition_variable cv;
    pthread_t thread{};
    bool running = false;
    std::vector<std::unique_ptr<Buffer>> buffers[2];
    std::deque<Buffer *> queue[2];
    std::deque<std::pair<OMX_COMMANDTYPE,unsigned>> commands;
    OMX_STATETYPE state = OMX_StateLoaded;
    fl_encoder *core = nullptr;
    bool stop = false, idr = true, eos = false;
    unsigned interval = 60;
    bool cbr = false;
    std::vector<unsigned char> planar;
    const unsigned char *packet = nullptr;
    size_t left = 0;
    OMX_TICKS pts{};
    unsigned flags = 0;
    static Encoder &get(OMX_HANDLETYPE h) {
        return *static_cast<Encoder *>(static_cast<OMX_COMPONENTTYPE *>(h)->pComponentPrivate);
    }
    unsigned coding() const { return index ? hevc : unsigned(OMX_VIDEO_CodingAVC); }
    void notify(Lock &lock, OMX_EVENTTYPE event, unsigned a, unsigned b) {
        lock.unlock();
        callbacks.EventHandler(&api, app, event, a, b, nullptr);
        lock.lock();
    }
    void done(Lock &lock, unsigned port) {
        auto *buf = queue[port].front();
        queue[port].pop_front();
        buf->queued = false;
        auto callback = port ? callbacks.FillBufferDone : callbacks.EmptyBufferDone;
        lock.unlock();
        callback(&api, app, &buf->header);
        lock.lock();
    }
    void drain(Lock &lock, unsigned port) {
        for (unsigned i : {input,output}) {
            if (port != OMX_ALL && port != i) continue;
            for (size_t n = queue[i].size(); n; --n) {
                Header &h = queue[i].front()->header;
                h.nFilledLen = h.nFlags = h.nOffset = 0;
                done(lock,i);
            }
        }
        left = 0;
        eos = false;
        idr = true;
    }
    Error start() {
        const auto &v = ports[input].format.video;
        int rc = fl_encoder_open_mode(&core,index+1,v.nFrameWidth,v.nFrameHeight,
                                 v.xFramerate >> 16,ports[output].format.video.nBitrate,interval,cbr);
        return rc == 0 ? ok : rc == -EINVAL ? OMX_ErrorUnsupportedSetting : OMX_ErrorInsufficientResources;
    }
    Error encode(Header &h) {
        const auto &v = ports[input].format.video;
        if (h.nOffset > h.nAllocLen || h.nFilledLen > h.nAllocLen-h.nOffset)
            return bad;
        pts = h.nTimeStamp;
        flags = h.nFlags & OMX_BUFFERFLAG_EOS;
        if (!h.nFilledLen && flags) return ok;
        unsigned stride = v.nStride, height = v.nSliceHeight;
        size_t area = size_t(stride)*height;
        if (h.nFilledLen < area + area/2) return OMX_ErrorStreamCorrupt;
        auto *y = h.pBuffer + h.nOffset;
        auto *u = y + area;
        if (v.eColorFormat == OMX_COLOR_FormatYUV420SemiPlanar) {
            planar.resize(area/2);
            for (size_t k = 0; k < area/4; ++k) {
                planar[k] = u[k*2];
                planar[k+area/4] = u[k*2+1];
            }
            u = planar.data();
        }
        if (fl_encoder_frame(core,y,u,u+area/4,stride,stride/2,idr,&packet,&left) || !packet || !left) {
            left = 0;
            return OMX_ErrorHardware;
        }
        idr = false;
        for (size_t i=2; i+1<left; ++i) {
            if (packet[i-2] || packet[i-1] || packet[i]!=1) continue;
            unsigned nal = index ? (packet[i+1]>>1)&63 : packet[i+1]&31;
            if (index ? (nal>=16 && nal<=21) : nal==5) flags |= OMX_BUFFERFLAG_SYNCFRAME;
        }
        return ok;
    }
    bool ready() {
        if (stop) return true;
        if (!commands.empty()) {
            auto [cmd, arg] = commands.front();
            if (cmd == OMX_CommandStateSet) {
                if (state == OMX_StateLoaded && arg == OMX_StateIdle)
                    for (auto &p : ports) if (p.bEnabled && !p.bPopulated) return false;
                if (state == OMX_StateIdle && arg == OMX_StateLoaded)
                    for (auto &b : buffers) if (!b.empty()) return false;
            }
            return true;
        }
        return state == OMX_StateExecuting && !eos && !queue[1].empty() && (left || !queue[0].empty());
    }
    Error transition(Lock &lock, unsigned next) {
        if (state == next) return OMX_ErrorSameState;
        if (state == OMX_StateLoaded && next == OMX_StateIdle) {
            Error e = start();
            if (e != ok) return e;
        } else if (state == OMX_StateIdle && next == OMX_StateLoaded) {
            fl_encoder_close(core);
            core = nullptr;
        } else if (next == OMX_StateIdle && (state == OMX_StateExecuting || state == OMX_StatePause)) {
            state = OMX_StateIdle;
            drain(lock,OMX_ALL);
            return ok;
        } else if (!((state == OMX_StateIdle || state == OMX_StatePause || state == OMX_StateExecuting) &&
                     (next == OMX_StateExecuting || next == OMX_StatePause))) {
            return OMX_ErrorIncorrectStateTransition;
        }
        state = static_cast<OMX_STATETYPE>(next);
        return ok;
    }
    void work() {
        Lock lock(mutex);
        for (;;) {
            cv.wait(lock,[&]{return ready();});
            if (stop) break;
            if (!commands.empty()) {
                auto [cmd,arg] = commands.front();
                commands.pop_front();
                Error e = ok;
                if (cmd == OMX_CommandStateSet) e = transition(lock,arg);
                else if (cmd == OMX_CommandFlush) drain(lock,arg);
                else {
                    for (unsigned i : {input,output}) {
                        if (arg != OMX_ALL && arg != i) continue;
                        bool enable = cmd == OMX_CommandPortEnable;
                        ports[i].bEnabled = enable ? OMX_TRUE : OMX_FALSE;
                        if (!enable) drain(lock,i);
                        cv.wait(lock,[&]{return stop || state == OMX_StateLoaded ||
                            (enable ? bool(ports[i].bPopulated) : buffers[i].empty());});
                        if (stop) return;
                    }
                }
                if (e != ok) notify(lock, OMX_EventError,e,0);
                else if (cmd != OMX_CommandStateSet && arg == OMX_ALL) {
                    notify(lock, OMX_EventCmdComplete,cmd,0);
                    notify(lock, OMX_EventCmdComplete,cmd,1);
                } else notify(lock, OMX_EventCmdComplete,cmd,arg);
                continue;
            }
            if (!left) {
                Header &h = queue[0].front()->header;
                Error e = encode(h);
                h.nFilledLen = 0;
                done(lock,input);
                if (e != ok) {
                    notify(lock,OMX_EventError,e,0);
                    continue;
                }
            }
            Header &out = queue[1].front()->header;
            size_t n = std::min(left,size_t(out.nAllocLen));
            if (n) {
                memcpy(out.pBuffer,packet,n);
                packet += n;
                left -= n;
            }
            out.nOffset = 0;
            out.nFilledLen = n;
            out.nTimeStamp = pts;
            out.nFlags = left ? flags & OMX_BUFFERFLAG_SYNCFRAME : flags | OMX_BUFFERFLAG_ENDOFFRAME;
            flags &= ~OMX_BUFFERFLAG_SYNCFRAME;
            eos = out.nFlags & OMX_BUFFERFLAG_EOS;
            done(lock,output);
            if (eos) notify(lock,OMX_EventBufferFlag,output,OMX_BUFFERFLAG_EOS);
        }
    }
    Error add(Header **result, unsigned port, OMX_PTR priv, unsigned size, OMX_U8 *external) {
        Lock lock(mutex);
        if (port > 1) return OMX_ErrorBadPortIndex;
        if (!result || size < ports[port].nBufferSize || size > 128*1024*1024) return bad;
        if (ports[port].bPopulated) return OMX_ErrorIncorrectStateOperation;
        auto b = std::make_unique<Buffer>();
        if (!external) b->memory.reset(new(std::nothrow) OMX_U8[size]);
        Header &h = b->header;
        init(h);
        h.pBuffer = external ? external : b->memory.get();
        if (!h.pBuffer) return OMX_ErrorInsufficientResources;
        b->base = h.pBuffer;
        b->capacity = h.nAllocLen = size;
        h.pAppPrivate = priv;
        h.nInputPortIndex = port ? OMX_ALL : 0;
        h.nOutputPortIndex = port ? 1 : OMX_ALL;
        buffers[port].push_back(std::move(b));
        *result = &h;
        if (buffers[port].size() == ports[port].nBufferCountActual) ports[port].bPopulated = OMX_TRUE;
        cv.notify_one();
        return ok;
    }
    Error submit(unsigned port, Header *h) {
        Lock lock(mutex);
        if ((state != OMX_StateExecuting && state != OMX_StatePause) || !ports[port].bEnabled)
            return OMX_ErrorIncorrectStateOperation;
        for (auto &b: buffers[port]) if (h == &b->header) {
            if (b->queued || h->pBuffer != b->base || h->nAllocLen != b->capacity) return bad;
            b->queued = true;
            queue[port].push_back(b.get());
            cv.notify_one();
            return ok;
        }
        return bad;
    }
    Error parameter(unsigned key, void *ptr, bool set) {
        Lock lock(mutex);
        if (!ptr) return bad;
        if (set && (state != OMX_StateLoaded || !buffers[0].empty() || !buffers[1].empty()))
            return OMX_ErrorIncorrectStateOperation;
        unsigned size;
        memcpy(&size,ptr,4);
        if (key == OMX_IndexParamStandardComponentRole) {
            auto *r = static_cast<OMX_PARAM_COMPONENTROLETYPE *>(ptr);
            if (size < sizeof *r) return bad;
            if (set) return strncmp(reinterpret_cast<char *>(r->cRole),roles[index],sizeof r->cRole) ?
                            OMX_ErrorUnsupportedSetting : ok;
            strcpy(reinterpret_cast<char *>(r->cRole),roles[index]);
            return ok;
        }
        if (key == OMX_IndexParamVideoInit && !set) {
            auto *v = static_cast<OMX_PORT_PARAM_TYPE *>(ptr);
            if (size < sizeof *v) return bad;
            v->nPorts=2; v->nStartPortNumber=0;
            return ok;
        }
        if (size < 12) return bad;
        unsigned port;
        memcpy(&port,static_cast<unsigned char *>(ptr)+8,4);
        if (port > 1) return OMX_ErrorBadPortIndex;
        auto &p = ports[port];
        auto &v = p.format.video;
        switch (key) {
        case OMX_IndexParamPortDefinition: {
            auto &d = *static_cast<Port *>(ptr);
            if (size < sizeof d) return bad;
            if (!set) { d = p; return ok; }
            if (d.nBufferCountActual < p.nBufferCountMin || d.nBufferCountActual > 32) return bad;
            auto f = d.format.video;
            unsigned w = f.nFrameWidth, h = f.nFrameHeight;
            if (w < 64 || h < 64 || w > 4096 || h > 4096 || ((w|h)&1)) return bad;
            if (f.nStride <= 0) f.nStride = w;
            if (!f.nSliceHeight) f.nSliceHeight = h;
            if (!port && (unsigned(f.nStride) < w || f.nStride > 8192 || f.nSliceHeight < h ||
                f.nSliceHeight > 8192 || ((f.nStride|f.nSliceHeight)&1))) return bad;
            if (!port && f.eColorFormat != OMX_COLOR_FormatYUV420Planar &&
                f.eColorFormat != OMX_COLOR_FormatYUV420SemiPlanar) return OMX_ErrorUnsupportedSetting;
            if (port && unsigned(f.eCompressionFormat)!=coding()) return OMX_ErrorUnsupportedSetting;
            if (!port && (f.xFramerate < 65536 || f.xFramerate > (60u<<16))) return bad;
            if (d.nBufferSize > 128*1024*1024) return bad;
            v = f;
            v.cMIMEType = nullptr;
            p.nBufferCountActual = d.nBufferCountActual;
            p.nBufferSize = std::max(d.nBufferSize,port ? 4096u : f.nStride*f.nSliceHeight*3/2);
            return ok;
        }
        case OMX_IndexParamVideoPortFormat: {
            auto &f = *static_cast<OMX_VIDEO_PARAM_PORTFORMATTYPE *>(ptr);
            if (size < sizeof f) return bad;
            if (set) {
                if (port) return unsigned(f.eCompressionFormat)==coding()?ok:OMX_ErrorUnsupportedSetting;
                if (f.eColorFormat != OMX_COLOR_FormatYUV420Planar &&
                    f.eColorFormat != OMX_COLOR_FormatYUV420SemiPlanar) return OMX_ErrorUnsupportedSetting;
                v.eColorFormat = f.eColorFormat;
            } else {
                if (f.nIndex > (port ? 0u : 1u)) return OMX_ErrorNoMore;
                f.eCompressionFormat = v.eCompressionFormat;
                f.eColorFormat = port ? OMX_COLOR_FormatUnused :
                    (f.nIndex ? OMX_COLOR_FormatYUV420SemiPlanar : OMX_COLOR_FormatYUV420Planar);
                f.xFramerate = v.xFramerate;
            }
            return ok;
        }
        case OMX_IndexParamVideoBitrate: {
            auto &b = *static_cast<OMX_VIDEO_PARAM_BITRATETYPE *>(ptr);
            if (!port || size < sizeof b) return bad;
            if (set) {
                if ((b.eControlRate != OMX_Video_ControlRateVariable &&
                     (index || b.eControlRate != OMX_Video_ControlRateConstant)) || b.nTargetBitrate < 1000 ||
                    b.nTargetBitrate > 100000000) return OMX_ErrorUnsupportedSetting;
                cbr = b.eControlRate == OMX_Video_ControlRateConstant;
                v.nBitrate = b.nTargetBitrate;
            } else {
                b.eControlRate=cbr ? OMX_Video_ControlRateConstant : OMX_Video_ControlRateVariable;
                b.nTargetBitrate=v.nBitrate;
            }
            return ok;
        }
        case OMX_IndexParamVideoAvc: {
            auto &a = *static_cast<OMX_VIDEO_PARAM_AVCTYPE *>(ptr);
            if (index || !port || size < sizeof a) return bad;
            if (set) {
                if (a.nBFrames || a.nPFrames >= 65535 || a.bEntropyCodingCABAC ||
                    a.eProfile!=OMX_VIDEO_AVCProfileBaseline) return OMX_ErrorUnsupportedSetting;
                interval=a.nPFrames+1;
            } else {
                a.eProfile=OMX_VIDEO_AVCProfileBaseline;
                a.nPFrames=interval-1; a.nBFrames=0; a.bEntropyCodingCABAC=OMX_FALSE;
            }
            return ok;
        }
        case OMX_IndexParamVideoHevc: {
            auto &a = *static_cast<CodecVideoParamHevc *>(ptr);
            if (!index || !port || size < sizeof a) return bad;
            if (set) {
                if (a.keyFrameInterval > 65535 || unsigned(a.profile)!=1) return OMX_ErrorUnsupportedSetting;
                interval=a.keyFrameInterval ? a.keyFrameInterval : 60;
            } else { a.keyFrameInterval=interval; a.profile=static_cast<CodecHevcProfile>(1); }
            return ok;
        }
        case OMX_IndexParamSupportBufferType:
            if (set || size < sizeof(SupportBufferType)) return bad;
            static_cast<SupportBufferType *>(ptr)->bufferTypes=CODEC_BUFFER_TYPE_VIRTUAL_ADDR;
            return ok;
        case OMX_IndexParamSupportBufferTypeV2:
            if (set || size < sizeof(SupportBufferTypeV2)) return bad;
            static_cast<SupportBufferTypeV2 *>(ptr)->supportedUseBufTypes=CODEC_BUFFER_TYPE_VIRTUAL_ADDR;
            static_cast<SupportBufferTypeV2 *>(ptr)->supportedAllocBufTypes=CODEC_BUFFER_TYPE_VIRTUAL_ADDR;
            return ok;
        case OMX_IndexParamUseBufferType:
            if (!set || size < sizeof(UseBufferType)) return bad;
            return static_cast<UseBufferType *>(ptr)->bufferType == CODEC_BUFFER_TYPE_VIRTUAL_ADDR ?
                ok : OMX_ErrorUnsupportedSetting;
        default: return OMX_ErrorUnsupportedIndex;
        }
    }
    Encoder(unsigned n, OMX_PTR priv, OMX_CALLBACKTYPE cb) : callbacks(cb),app(priv),index(n) {
        init(api);
        api.pComponentPrivate=this;
        api.pApplicationPrivate=app;
        for (unsigned i : {input,output}) {
            Port &p=ports[i];
            init(p);
            p.nPortIndex=i;
            p.eDir=i?OMX_DirOutput:OMX_DirInput;
            p.nBufferCountActual=4;
            p.nBufferCountMin=2;
            p.bEnabled=OMX_TRUE;
            p.eDomain=OMX_PortDomainVideo;
            p.nBufferSize=320*240*3/2;
            auto &v=p.format.video;
            v.nFrameWidth=v.nStride=320;
            v.nFrameHeight=v.nSliceHeight=240;
            v.xFramerate=30<<16;
            v.nBitrate=512000;
            v.eCompressionFormat=i?static_cast<OMX_VIDEO_CODINGTYPE>(coding()):OMX_VIDEO_CodingUnused;
            v.eColorFormat=i?OMX_COLOR_FormatUnused:OMX_COLOR_FormatYUV420Planar;
        }
        api.GetComponentVersion=[](OMX_HANDLETYPE h, OMX_STRING name, OMX_VERSIONTYPE *comp,
                                   OMX_VERSIONTYPE *spec, OMX_UUIDTYPE *uuid) {
            if (!name || !comp || !spec || !uuid) return bad;
            auto &a=get(h);
            strcpy(name,names[a.index]);
            comp->nVersion=spec->nVersion=a.api.nVersion.nVersion;
            memset(uuid,0,sizeof *uuid);
            memcpy(uuid,name,strlen(name));
            return ok;
        };
        api.GetState=[](OMX_HANDLETYPE h, OMX_STATETYPE *s) {
            if (!s) return bad;
            auto &a=get(h); Lock lock(a.mutex); *s=a.state; return ok;
        };
        api.SendCommand=[](OMX_HANDLETYPE h, OMX_COMMANDTYPE cmd, OMX_U32 arg, OMX_PTR) {
            if (cmd!=OMX_CommandStateSet && cmd!=OMX_CommandFlush && cmd!=OMX_CommandPortEnable &&
                cmd!=OMX_CommandPortDisable) return OMX_ErrorNotImplemented;
            if (cmd!=OMX_CommandStateSet && arg!=OMX_ALL && arg>1) return OMX_ErrorBadPortIndex;
            auto &a=get(h); Lock lock(a.mutex);
            a.commands.emplace_back(cmd,arg); a.cv.notify_one(); return ok;
        };
        api.SetCallbacks=[](OMX_HANDLETYPE h, OMX_CALLBACKTYPE *cb, OMX_PTR priv) {
            if (!cb || !cb->EventHandler || !cb->FillBufferDone || !cb->EmptyBufferDone) return bad;
            auto &a=get(h); Lock lock(a.mutex);
            if (a.state!=OMX_StateLoaded || !a.commands.empty()) return OMX_ErrorIncorrectStateOperation;
            a.callbacks=*cb; a.api.pApplicationPrivate=a.app=priv; return ok;
        };
        api.SetParameter=[](OMX_HANDLETYPE h,OMX_INDEXTYPE k,void *p){return get(h).parameter(k,p,true);};
        api.GetParameter=[](OMX_HANDLETYPE h,OMX_INDEXTYPE k,void *p){return get(h).parameter(k,p,false);};
        api.SetConfig=[](OMX_HANDLETYPE h,OMX_INDEXTYPE k,void *p){
            if (k!=OMX_IndexConfigVideoIntraVOPRefresh) return OMX_ErrorUnsupportedIndex;
            auto *r=static_cast<OMX_CONFIG_INTRAREFRESHVOPTYPE *>(p);
            if (!r || r->nSize<sizeof *r || r->nPortIndex!=1) return bad;
            auto &a=get(h); Lock lock(a.mutex);
            a.idr=r->IntraRefreshVOP; return ok;
        };
        api.GetConfig=[](OMX_HANDLETYPE,OMX_INDEXTYPE,void *){return OMX_ErrorUnsupportedIndex;};
        api.GetExtensionIndex=[](OMX_HANDLETYPE,OMX_STRING,OMX_INDEXTYPE *){return OMX_ErrorUnsupportedIndex;};
        api.ComponentRoleEnum=[](OMX_HANDLETYPE h,OMX_U8 *role,OMX_U32 i){
            if (i) return OMX_ErrorNoMore;
            if (!role) return bad;
            strcpy(reinterpret_cast<char *>(role),roles[get(h).index]); return ok;
        };
        api.UseBuffer=[](OMX_HANDLETYPE h,Header **b,OMX_U32 i,OMX_PTR a,OMX_U32 size,OMX_U8 *data) {
            return data?get(h).add(b,i,a,size,data):bad;
        };
        api.AllocateBuffer=[](OMX_HANDLETYPE h,Header **b,OMX_U32 i,OMX_PTR a,OMX_U32 size) {
            return get(h).add(b,i,a,size,nullptr);
        };
        api.FreeBuffer=[](OMX_HANDLETYPE h,OMX_U32 i,Header *b) {
            if (i>1) return OMX_ErrorBadPortIndex;
            auto &a=get(h); Lock lock(a.mutex);
            auto &list=a.buffers[i];
            for (auto it=list.begin();it!=list.end();++it) if (&(*it)->header==b) {
                if ((*it)->queued) return OMX_ErrorIncorrectStateOperation;
                list.erase(it); a.ports[i].bPopulated=OMX_FALSE; a.cv.notify_one(); return ok;
            }
            return bad;
        };
        api.EmptyThisBuffer=[](OMX_HANDLETYPE h,Header *b){return get(h).submit(0,b);};
        api.FillThisBuffer=[](OMX_HANDLETYPE h,Header *b){return get(h).submit(1,b);};
        api.UseEGLImage=[](OMX_HANDLETYPE,Header **,OMX_U32,OMX_PTR,void *){return OMX_ErrorNotImplemented;};
        api.ComponentTunnelRequest=[](OMX_HANDLETYPE,OMX_U32,OMX_HANDLETYPE,OMX_U32,OMX_TUNNELSETUPTYPE *){
            return OMX_ErrorTunnelingUnsupported;
        };
        api.ComponentDeInit=[](OMX_HANDLETYPE h){return get(h).shutdown();};
        // Kvazaar's recursive CTU search exceeds the OHOS default worker stack.
        pthread_attr_t attr;
        if (pthread_attr_init(&attr)) throw std::bad_alloc();
        int rc = pthread_attr_setstacksize(&attr, 4u << 20);
        if (!rc) rc = pthread_create(&thread, &attr, [](void *opaque) -> void * {
            static_cast<Encoder *>(opaque)->work();
            return nullptr;
        }, this);
        pthread_attr_destroy(&attr);
        if (rc) throw std::bad_alloc();
        running = true;
    }
    Error shutdown() {
        if (!running) return ok;
        if (pthread_equal(thread,pthread_self())) return OMX_ErrorIncorrectStateOperation;
        {Lock lock(mutex); stop=true; cv.notify_all();}
        if (pthread_join(thread,nullptr)) return OMX_ErrorUndefined;
        running = false;
        if (core) fl_encoder_close(core);
        core=nullptr;
        return ok;
    }
};
std::atomic<unsigned> references{};
}
extern "C" {
Error OMX_Init() { ++references; return ok; }
Error OMX_Deinit() {
    unsigned n=references.load();
    while (n && !references.compare_exchange_weak(n,n-1)) {}
    return n?ok:OMX_ErrorInvalidState;
}
Error OMX_ComponentNameEnum(OMX_STRING dst,OMX_U32 len,OMX_U32 i) {
    if (i>=2) return OMX_ErrorNoMore;
    if (!dst || len<=strlen(names[i])) return bad;
    strcpy(dst,names[i]); return ok;
}
Error OMX_GetRolesOfComponent(OMX_STRING name,OMX_U32 *count,OMX_U8 **out) {
    int i=lookup(name,names);
    if (!count) return bad;
    if (i<0) return OMX_ErrorComponentNotFound;
    if (out && (!*count || !*out)) return bad;
    if (out) strcpy(reinterpret_cast<char *>(*out),roles[i]);
    *count=1; return ok;
}
Error OMX_GetComponentsOfRole(OMX_STRING role,OMX_U32 *count,OMX_U8 **out) {
    int i=lookup(role,roles);
    if (!count) return bad;
    if (i<0) { *count=0; return ok; }
    if (out && (!*count || !*out)) return bad;
    if (out) strcpy(reinterpret_cast<char *>(*out),names[i]);
    *count=1; return ok;
}
Error OMX_GetHandle(OMX_HANDLETYPE *h,OMX_STRING name,OMX_PTR priv,OMX_CALLBACKTYPE *cb) {
    if (!h || !cb || !cb->EventHandler || !cb->FillBufferDone || !cb->EmptyBufferDone) return bad;
    *h=nullptr;
    if (!references.load()) return OMX_ErrorInvalidState;
    int i=lookup(name,names);
    if (i<0) return OMX_ErrorComponentNotFound;
    if (busy[i].exchange(true)) return OMX_ErrorInsufficientResources;
    try {
        auto *a=new Encoder(i,priv,*cb); *h=&a->api;
    } catch (...) {
        busy[i]=false;
        return OMX_ErrorInsufficientResources;
    }
    return ok;
}
Error OMX_FreeHandle(OMX_HANDLETYPE h) {
    if (!h) return bad;
    auto &a=Encoder::get(h);
    Error e=a.shutdown();
    if (e!=ok) return e;
    unsigned i=a.index; delete &a; busy[i]=false; return ok;
}
Error OMX_GetContentPipe(OMX_HANDLETYPE *,OMX_STRING){return OMX_ErrorNotImplemented;}
Error OMX_SetupTunnel(OMX_HANDLETYPE,OMX_U32,OMX_HANDLETYPE,OMX_U32){return OMX_ErrorTunnelingUnsupported;}
}
