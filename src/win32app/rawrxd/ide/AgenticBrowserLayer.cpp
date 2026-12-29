#undef NOINTERFACE
#include <windows.h>
#include "AgenticBrowserLayer.hpp"

#include <exdisp.h>
#include <olectl.h>
#include <mshtml.h>
#include <objbase.h>
#include <oaidl.h>
#include <ocidl.h>
#include <oleidl.h>
#include <objidl.h>
#include <exdispid.h>

#undef CreateWindow

namespace RawrXD {
namespace Ide {
namespace {

// BrowserInPlaceFrame: single inheritance from IOleInPlaceFrame (brings
// IOleInPlaceUIWindow -> IOleWindow). Exactly the 15 required methods, `override`
// on each so signature mismatches surface at compile time.
class BrowserInPlaceFrame : public IOleInPlaceFrame {
public:
    explicit BrowserInPlaceFrame(HWND parent) : m_parent(parent) {}
    // IUnknown
    HRESULT __stdcall QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == IID_IUnknown || riid == IID_IOleInPlaceFrame) { *ppv = static_cast<IOleInPlaceFrame*>(this); AddRef(); return S_OK; }
        if (riid == IID_IOleInPlaceUIWindow || riid == IID_IOleWindow) { *ppv = static_cast<IOleInPlaceUIWindow*>(this); AddRef(); return S_OK; }
        *ppv = nullptr; return E_NOINTERFACE;
    }
    ULONG __stdcall AddRef() override { return ++m_ref; }
    ULONG __stdcall Release() override { const ULONG n = --m_ref; if (!n) delete this; return n; }
    // IOleWindow
    HRESULT __stdcall GetWindow(HWND* h) override { if (h) *h = m_parent; return S_OK; }
    HRESULT __stdcall ContextSensitiveHelp(BOOL) override { return E_NOTIMPL; }
    // IOleInPlaceUIWindow
    HRESULT __stdcall GetBorder(LPRECT) override { return E_NOTIMPL; }
    HRESULT __stdcall RequestBorderSpace(LPCBORDERWIDTHS) override { return E_NOTIMPL; }
    HRESULT __stdcall SetBorderSpace(LPCBORDERWIDTHS) override { return S_OK; }
    HRESULT __stdcall SetActiveObject(IOleInPlaceActiveObject*, LPCOLESTR) override { return S_OK; }
    // IOleInPlaceFrame
    HRESULT __stdcall InsertMenus(HMENU, LPOLEMENUGROUPWIDTHS) override { return S_OK; }
    HRESULT __stdcall SetMenu(HMENU, HOLEMENU, HWND) override { return S_OK; }
    HRESULT __stdcall RemoveMenus(HMENU) override { return S_OK; }
    HRESULT __stdcall SetStatusText(LPCOLESTR) override { return S_OK; }
    HRESULT __stdcall EnableModeless(BOOL) override { return S_OK; }
    HRESULT __stdcall TranslateAccelerator(LPMSG, WORD) override { return S_OK; }
private:
    HWND m_parent = nullptr;
    ULONG m_ref = 1;
};

class BrowserSite : public IOleClientSite, public IOleInPlaceSite {
public:
    explicit BrowserSite(HWND parent) : m_parent(parent) {}
    virtual ~BrowserSite() = default;

    HRESULT __stdcall QueryInterface(REFIID riid, void** ppv) {
        if (!ppv) return E_POINTER;
        if (riid == IID_IUnknown || riid == IID_IOleClientSite) {
            *ppv = static_cast<IOleClientSite*>(this); AddRef(); return S_OK;
        }
        if (riid == IID_IOleInPlaceSite || riid == IID_IOleWindow) {
            *ppv = static_cast<IOleInPlaceSite*>(this); AddRef(); return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG __stdcall AddRef() { return ++m_ref; }
    ULONG __stdcall Release() { const ULONG n = --m_ref; if (!n) delete this; return n; }

    HRESULT __stdcall SaveObject() { return S_OK; }
    HRESULT __stdcall GetMoniker(DWORD, DWORD, IMoniker**) { return E_NOTIMPL; }
    HRESULT __stdcall GetContainer(IOleContainer**) { return E_NOTIMPL; }
    HRESULT __stdcall ShowObject() { return S_OK; }
    HRESULT __stdcall OnShowWindow(BOOL) { return S_OK; }
    HRESULT __stdcall RequestNewObjectLayout() { return E_NOTIMPL; }

    HRESULT __stdcall GetWindow(HWND* phwnd) { if (phwnd) *phwnd = m_parent; return S_OK; }
    HRESULT __stdcall ContextSensitiveHelp(BOOL) { return E_NOTIMPL; }
    HRESULT __stdcall CanInPlaceActivate() { return S_OK; }
    HRESULT __stdcall OnInPlaceActivate() { return S_OK; }
    HRESULT __stdcall OnUIActivate() { return S_OK; }
    HRESULT __stdcall GetWindowContext(IOleInPlaceFrame** ppFrame, IOleInPlaceUIWindow** ppDoc,
                                       LPRECT, LPRECT, LPOLEINPLACEFRAMEINFO) {
        if (!m_frame) m_frame = new BrowserInPlaceFrame(m_parent);
        m_frame->AddRef();
        if (ppFrame) *ppFrame = m_frame;
        if (ppDoc) *ppDoc = m_frame;  // same object (single inheritance)
        return S_OK;
    }
    HRESULT __stdcall Scroll(SIZE) { return E_NOTIMPL; }
    HRESULT __stdcall OnPosRectChange(LPCRECT) { return S_OK; }
    HRESULT __stdcall OnInPlaceDeactivate() { return S_OK; }
    HRESULT __stdcall OnUIDeactivate(BOOL) { return S_OK; }
    HRESULT __stdcall DiscardUndoState() { return S_OK; }
    HRESULT __stdcall DeactivateAndUndo() { return S_OK; }

private:
    HWND m_parent = nullptr;
    ULONG m_ref = 1;
    BrowserInPlaceFrame* m_frame = nullptr;
};

} // namespace

class EventSink : public IDispatch {
public:
    EventSink() : m_ref(1) {}
    HRESULT __stdcall QueryInterface(REFIID riid, void** ppv) {
        if (!ppv) return E_POINTER;
        if (riid == IID_IUnknown || riid == IID_IDispatch) { *ppv = static_cast<IDispatch*>(this); AddRef(); return S_OK; }
        *ppv = nullptr; return E_NOINTERFACE;
    }
    ULONG __stdcall AddRef() { return ++m_ref; }
    ULONG __stdcall Release() { const ULONG n = --m_ref; if (!n) delete this; return n; }
    HRESULT __stdcall GetTypeInfoCount(UINT* p) { if (p) *p = 0; return S_OK; }
    HRESULT __stdcall GetTypeInfo(UINT, LCID, ITypeInfo**) { return E_NOTIMPL; }
    HRESULT __stdcall GetIDsOfNames(REFIID, LPOLESTR*, UINT, LCID, DISPID*) { return E_NOTIMPL; }
    HRESULT __stdcall Invoke(DISPID id, REFIID, LCID, WORD, DISPPARAMS* p, VARIANT* v, EXCEPINFO* e, UINT* a) {
        if (v) VariantInit(v);
        if (id == DISPID_DOCUMENTCOMPLETE) complete = true;
        if (id == DISPID_NAVIGATECOMPLETE2) {
            // p[0] is the top-level browser dispatch; only mark complete for it.
            if (p && p->cArgs > 0 && p->rgvarg && p->rgvarg[0].vt == VT_DISPATCH && p->rgvarg[0].pdispVal) {
                navigateComplete = true;
            } else { navigateComplete = true; }
        }
        if (id == DISPID_TITLECHANGE) {
            if (v && v->vt == VT_BSTR && v->bstrVal) { title = v->bstrVal; titleChanged = true; }
        }
        if (id == DISPID_NAVIGATEERROR) { navigateError = true; }
        if (e) e->scode = S_OK;
        if (a) *a = 0;
        return S_OK;
    }
    volatile bool complete = false;
    volatile bool navigateComplete = false;
    volatile bool titleChanged = false;
    volatile bool navigateError = false;
    std::wstring title;
private:
    ULONG m_ref;
};

struct AgenticBrowserLayer::Impl {
    HWND hwnd = nullptr;
    IWebBrowser2* browser = nullptr;
    IOleObject* ole = nullptr;
    BrowserSite* site = nullptr;
    EventSink* sink = nullptr;
    DWORD cookie = 0;

    ~Impl() {
        if (browser) browser->Stop();
        if (ole) ole->Close(static_cast<OLECLOSE>(1));
        if (browser) browser->Release();
        if (ole) ole->Release();
        if (site) site->Release();
    }
};

AgenticBrowserLayer::AgenticBrowserLayer() : impl_(new Impl()) {}
AgenticBrowserLayer::~AgenticBrowserLayer() { delete impl_; }

void AgenticBrowserLayer::setBounds(const RECT& rc) {
    if (impl_ && impl_->hwnd)
        MoveWindow(impl_->hwnd, rc.left, rc.top, rc.right - rc.left, rc.bottom - rc.top, TRUE);
}

HWND AgenticBrowserLayer::CreateHost(HWND hParent, HINSTANCE) {
    if (!impl_) return nullptr;
    if (impl_->hwnd) return impl_->hwnd;
    if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) return nullptr;
    if (FAILED(CoCreateInstance(CLSID_WebBrowser, nullptr, CLSCTX_ALL, IID_IWebBrowser2,
                                reinterpret_cast<void**>(&impl_->browser))) || !impl_->browser)
        return nullptr;
    if (FAILED(impl_->browser->QueryInterface(IID_IOleObject,
                                              reinterpret_cast<void**>(&impl_->ole))) || !impl_->ole)
        return nullptr;
    // Persistence initialization (CoCreateInstance does not init the object).
    if (IPersistStreamInit* psi = nullptr) {
        if (SUCCEEDED(impl_->browser->QueryInterface(IID_IPersistStreamInit, reinterpret_cast<void**>(&psi))) && psi) {
            psi->InitNew();
            psi->Release();
        }
    }
    impl_->site = new BrowserSite(hParent);
    impl_->ole->SetClientSite(impl_->site);
    OleSetContainedObject(impl_->ole, TRUE);  // containment registration (full activation)
    RECT rc{0, 0, 200, 100};
    impl_->ole->DoVerb(OLEIVERB_SHOW, nullptr, impl_->site, 0, hParent, &rc);
    IOleWindow* win = nullptr;
    if (SUCCEEDED(impl_->ole->QueryInterface(IID_IOleWindow,
                                             reinterpret_cast<void**>(&win))) && win) {
        win->GetWindow(&impl_->hwnd);
        win->Release();
    }
    IConnectionPointContainer* cpc = nullptr;
    if (SUCCEEDED(impl_->browser->QueryInterface(IID_IConnectionPointContainer, reinterpret_cast<void**>(&cpc))) && cpc) {
        IConnectionPoint* cp = nullptr;
        if (SUCCEEDED(cpc->FindConnectionPoint(DIID_DWebBrowserEvents2, &cp)) && cp) {
            impl_->sink = new EventSink();
            cp->Advise(impl_->sink, &impl_->cookie);
            cp->Release();
        }
        cpc->Release();
    }
    impl_->browser->put_Visible(VARIANT_TRUE);
    return impl_->hwnd;
}

bool AgenticBrowserLayer::Navigate(const std::wstring& url) {
    if (!impl_ || !impl_->browser) return false;
    BSTR b = SysAllocString(url.c_str());
    VARIANT empty{};
    const HRESULT hr = impl_->browser->Navigate(b, &empty, &empty, &empty, &empty);
    SysFreeString(b);
    return SUCCEEDED(hr);
}

bool AgenticBrowserLayer::Back() { return impl_ && impl_->browser && SUCCEEDED(impl_->browser->GoBack()); }
bool AgenticBrowserLayer::Forward() { return impl_ && impl_->browser && SUCCEEDED(impl_->browser->GoForward()); }
bool AgenticBrowserLayer::Reload() { return impl_ && impl_->browser && SUCCEEDED(impl_->browser->Refresh()); }
bool AgenticBrowserLayer::Stop() { return impl_ && impl_->browser && SUCCEEDED(impl_->browser->Stop()); }
bool AgenticBrowserLayer::Focus() { if (impl_ && impl_->hwnd) SetFocus(impl_->hwnd); return impl_ && impl_->hwnd; }

std::wstring AgenticBrowserLayer::CurrentUrl() {
    if (!impl_ || !impl_->browser) return std::wstring();
    BSTR url = nullptr;
    std::wstring out;
    if (SUCCEEDED(impl_->browser->get_LocationURL(&url)) && url) {
        out = url;
        SysFreeString(url);
    }
    return out;
}

std::wstring AgenticBrowserLayer::DocumentTitle() {
    if (!impl_ || !impl_->browser) return std::wstring();
    IDispatch* dispatch = nullptr;
    const HRESULT docHr = impl_->browser->get_Document(&dispatch);
    std::fprintf(stderr, "[DOCUMENT_TRACE] hr=0x%08lX document=%p browser=%p tid=%lu\n",
                 static_cast<unsigned long>(docHr), static_cast<void*>(dispatch),
                 static_cast<void*>(impl_->browser), GetCurrentThreadId());
    std::fflush(stderr);
    if (FAILED(docHr) || !dispatch) return std::wstring();
    IHTMLDocument2* doc = nullptr;
    std::wstring title;
    if (SUCCEEDED(dispatch->QueryInterface(IID_IHTMLDocument2,
                                           reinterpret_cast<void**>(&doc))) && doc) {
        BSTR t = nullptr;
        if (SUCCEEDED(doc->get_title(&t)) && t) {
            title = t;
            SysFreeString(t);
        }
        doc->Release();
    }
    dispatch->Release();
    return title;
}

std::wstring AgenticBrowserLayer::DocumentBody() {
    if (!impl_ || !impl_->browser) return std::wstring();
    IDispatch* dispatch = nullptr;
    if (FAILED(impl_->browser->get_Document(&dispatch)) || !dispatch) return std::wstring();
    IHTMLDocument2* doc = nullptr;
    std::wstring text;
    if (SUCCEEDED(dispatch->QueryInterface(IID_IHTMLDocument2,
                                           reinterpret_cast<void**>(&doc))) && doc) {
        IHTMLElement* body = nullptr;
        if (SUCCEEDED(doc->get_body(&body)) && body) {
            BSTR t = nullptr;
            if (SUCCEEDED(body->get_innerText(&t)) && t) {
                text = t;
                SysFreeString(t);
            }
            body->Release();
        }
        doc->Release();
    }
    dispatch->Release();
    return text;
}

void AgenticBrowserLayer::Shutdown() {
    if (impl_ && impl_->browser && impl_->sink) {
        IConnectionPointContainer* cpc = nullptr;
        if (SUCCEEDED(impl_->browser->QueryInterface(IID_IConnectionPointContainer, reinterpret_cast<void**>(&cpc))) && cpc) {
            IConnectionPoint* cp = nullptr;
            if (SUCCEEDED(cpc->FindConnectionPoint(DIID_DWebBrowserEvents2, &cp)) && cp) {
                cp->Unadvise(impl_->cookie);
                cp->Release();
            }
            cpc->Release();
        }
    }
    if (impl_) impl_->~Impl();
    impl_ = nullptr;
}

bool AgenticBrowserLayer::WaitDocumentComplete(int timeoutMs) {
    if (!impl_ || !impl_->browser) return false;
    for (int i = 0; i < timeoutMs / 50; ++i) {
        MSG msg;
        while (PeekMessageA(&msg, nullptr, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageA(&msg); }
        if (impl_->sink && impl_->sink->complete) return true;
        // V05 trace: actual ReadyState/Busy on the owning STA thread.
        READYSTATE rs = READYSTATE_LOADING;
        const HRESULT readyHr = impl_->browser->get_ReadyState(&rs);
        VARIANT_BOOL busy = VARIANT_TRUE;
        const HRESULT busyHr = impl_->browser->get_Busy(&busy);
        std::fprintf(stderr, "[BROWSER_STATE] tid=%lu ready_hr=0x%08lX state=%d busy_hr=0x%08lX busy=%d\n",
                     GetCurrentThreadId(), static_cast<unsigned long>(readyHr),
                     static_cast<int>(rs), static_cast<unsigned long>(busyHr), static_cast<int>(busy));
        std::fflush(stderr);
        if (SUCCEEDED(readyHr) && rs == READYSTATE_COMPLETE && !busy) return true;
        Sleep(50);
    }
    return impl_->sink && impl_->sink->complete;
}

} // namespace Ide
} // namespace RawrXD