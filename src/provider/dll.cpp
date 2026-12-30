#include <windows.h>
#include <unknwn.h>

#include <new>
#include <string>

#include "../core/log.h"
#include "guid.h"
#include "provider.h"

namespace {

LONG g_objects = 0;

class Factory final : public IClassFactory {
public:
    Factory() { InterlockedIncrement(&g_objects); }
    IFACEMETHODIMP QueryInterface(REFIID riid, void** out) override {
        if (!out) return E_POINTER;
        if (riid != IID_IUnknown && riid != IID_IClassFactory) {
            *out = nullptr;
            return E_NOINTERFACE;
        }
        *out = static_cast<IClassFactory*>(this);
        AddRef();
        return S_OK;
    }
    IFACEMETHODIMP_(ULONG) AddRef() override { return static_cast<ULONG>(InterlockedIncrement(&refs_)); }
    IFACEMETHODIMP_(ULONG) Release() override {
        const LONG n = InterlockedDecrement(&refs_);
        if (!n) delete this;
        return static_cast<ULONG>(n);
    }
    IFACEMETHODIMP CreateInstance(IUnknown* outer, REFIID riid, void** out) override {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION;
        try {
            auto* p = new pl::Provider();
            const HRESULT hr = p->QueryInterface(riid, out);
            p->Release();
            return hr;
        } catch (const std::bad_alloc&) {
            return E_OUTOFMEMORY;
        }
    }
    IFACEMETHODIMP LockServer(BOOL lock) override {
        if (lock) InterlockedIncrement(&g_objects);
        else InterlockedDecrement(&g_objects);
        return S_OK;
    }

private:
    ~Factory() { InterlockedDecrement(&g_objects); }
    LONG refs_ = 1;
};

}  // namespace

BOOL WINAPI DllMain(HINSTANCE module, DWORD reason, void*) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(module);
        wchar_t path[MAX_PATH];
        const DWORD n = GetModuleFileNameW(module, path, MAX_PATH);
        if (n && n < MAX_PATH) {
            std::wstring log(path, n);
            log.resize(log.find_last_of(L'\\') + 1);
            pl::LogTo((log + L"logon.log").c_str());
        }
    }
    return TRUE;
}

// Выгружать не даём: LogonUI живёт минуты, а гонка с рабочим потоком стоила бы падения экрана входа.
STDAPI DllCanUnloadNow() { return S_FALSE; }

STDAPI DllGetClassObject(REFCLSID clsid, REFIID riid, void** out) {
    if (!out) return E_POINTER;
    *out = nullptr;
    if (clsid != pl::CLSID_PicoLogon) return CLASS_E_CLASSNOTAVAILABLE;
    auto* f = new (std::nothrow) Factory();
    if (!f) return E_OUTOFMEMORY;
    const HRESULT hr = f->QueryInterface(riid, out);
    f->Release();
    return hr;
}
