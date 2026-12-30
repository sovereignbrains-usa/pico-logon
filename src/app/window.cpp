#include "window.h"

#include <windows.h>
#include <cfgmgr32.h>
#include <commctrl.h>
#include <dwmapi.h>
#include <hidclass.h>
#include <hidsdi.h>
#include <objidl.h>
#include <windowsx.h>

#include <algorithm>
#include <cstdio>
#include <map>
#include <memory>
#include <thread>
#include <vector>
namespace Gdiplus {
using std::max;
using std::min;
}  // namespace Gdiplus
#include <gdiplus.h>

#include "../core/crypto.h"
#include "../core/store.h"
#include "binder.h"
#include "resource.h"

#ifdef PICO_FAKE
#include "../../tests/fido_fake.h"
#endif

#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdiplus.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "cfgmgr32.lib")
#pragma comment(lib, "ole32.lib")

namespace pl {

namespace {

constexpr wchar_t kClass[] = L"PicoLogonWindow";
constexpr wchar_t kTitle[] = L"Вход по плате";

// Цвета
constexpr COLORREF kBg = RGB(0x18, 0x18, 0x18);
constexpr COLORREF kCard = RGB(0x21, 0x21, 0x21);
constexpr COLORREF kField = RGB(0x12, 0x12, 0x12);
constexpr COLORREF kLine = RGB(0x38, 0x38, 0x38);
constexpr COLORREF kText = RGB(0xE6, 0xE6, 0xE6);
constexpr COLORREF kDim = RGB(0x9E, 0x9E, 0x9E);
constexpr COLORREF kAccent = RGB(0x2F, 0x6F, 0xEB);
constexpr COLORREF kFocus = RGB(0x8A, 0xB0, 0xFF);
constexpr COLORREF kGood = RGB(0x5F, 0xB9, 0x7F);
constexpr COLORREF kWarn = RGB(0xE0, 0xB0, 0x4A);
constexpr COLORREF kBad = RGB(0xE8, 0x7C, 0x76);
constexpr COLORREF kButton = RGB(0x2C, 0x2C, 0x2C);

constexpr int kWidth = 420, kPad = 24, kCtl = 36;

enum : int {
    idCardTitle = 100,
    idCardSub,
    idPinLabel,
    idPin,
    idPinShow,
    idPassLabel,
    idPass,
    idPassShow,
    idPassHint,
    idLock,
    idError,
    idBig,
    idSub,
    idNote,
    idPrimary,
    idSecond,
    idDanger,
};

constexpr UINT WM_BIND_PROGRESS = WM_APP + 1;  // wParam: нажатие, lParam: ждём плату
constexpr UINT WM_BIND_DONE = WM_APP + 2;      // lParam: BindResult*
constexpr UINT WM_BOARD = WM_APP + 3;          // wParam: плата на месте
constexpr UINT WM_RAISE = WM_APP + 4;

enum class View { Form, Progress, Bound, Confirm };

COLORREF Mix(COLORREF a, COLORREF b, float t) {
    auto m = [&](int x, int y) { return static_cast<BYTE>(x + (y - x) * t + 0.5f); };
    return RGB(m(GetRValue(a), GetRValue(b)), m(GetGValue(a), GetGValue(b)), m(GetBValue(a), GetBValue(b)));
}

Gdiplus::Color Gp(COLORREF c) { return {255, GetRValue(c), GetGValue(c), GetBValue(c)}; }

void Round(HDC dc, const RECT& r, float radius, COLORREF fill, COLORREF line = CLR_INVALID, float width = 1) {
    Gdiplus::Graphics g(dc);
    g.SetSmoothingMode(Gdiplus::SmoothingModeAntiAlias);
    g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHalf);
    const float in = line == CLR_INVALID ? 0.f : width / 2;
    const Gdiplus::RectF b(r.left + in, r.top + in, r.right - r.left - 2 * in, r.bottom - r.top - 2 * in);
    const float d = std::min({radius * 2, b.Width, b.Height});
    Gdiplus::GraphicsPath p;
    p.AddArc(b.X, b.Y, d, d, 180, 90);
    p.AddArc(b.GetRight() - d, b.Y, d, d, 270, 90);
    p.AddArc(b.GetRight() - d, b.GetBottom() - d, d, d, 0, 90);
    p.AddArc(b.X, b.GetBottom() - d, d, d, 90, 90);
    p.CloseFigure();
    if (fill != CLR_INVALID) {
        Gdiplus::SolidBrush br(Gp(fill));
        g.FillPath(&br, &p);
    }
    if (line != CLR_INVALID) {
        Gdiplus::Pen pen(Gp(line), width);
        g.DrawPath(&pen, &p);
    }
}

std::wstring TextOf(HWND h) {
    std::wstring s(static_cast<size_t>(GetWindowTextLengthW(h)) + 1, L'\0');
    s.resize(static_cast<size_t>(GetWindowTextW(h, s.data(), static_cast<int>(s.size()))));
    return s;
}

std::wstring Attempts(int n) {
    const int d = n % 10, h = n % 100;
    const wchar_t* w = d == 1 && h != 11 ? L" попытка" : d >= 2 && d <= 4 && (h < 12 || h > 14) ? L" попытки" : L" попыток";
    return std::to_wstring(n) + w;
}

std::wstring DateOf(uint64_t created) {
    FILETIME ft{static_cast<DWORD>(created), static_cast<DWORD>(created >> 32)}, local;
    SYSTEMTIME st;
    if (!created || !FileTimeToLocalFileTime(&ft, &local) || !FileTimeToSystemTime(&local, &st)) return {};
    wchar_t s[16];
    swprintf_s(s, L"%02u.%02u.%u", st.wDay, st.wMonth, st.wYear);
    return s;
}

class Window {
public:
    HWND hwnd = nullptr;

    bool Create(int x, int y, UINT dpi);
    void SetDpi(UINT dpi);
    void Go(View v);
    LRESULT Handle(UINT m, WPARAM w, LPARAM l);
    static LRESULT CALLBACK Proc(HWND h, UINT m, WPARAM w, LPARAM l);

    void Command(int id, int code);
    void Fail(const std::wstring& text, int field = 0);
    void ShowProgress(BindProgress p);
    void SetBoard(bool present);
    HWND Ctl(int id) const { return GetDlgItem(hwnd, id); }

    View view = View::Form;
    int hoverId = 0;

private:
    int S(int v) const { return MulDiv(v, static_cast<int>(dpi_), 96); }
    void MakeFonts();
    void Layout();
    void Paint();
    void DrawButton(const DRAWITEMSTRUCT& d);
    void Refresh();
    void StartBind();
    void Done(std::unique_ptr<BindResult> r);
    void ToggleShow(int edit, int button);
    void ClearSecrets();
    bool IsBound() const { return store::Load(sid_).has_value(); }
    void Text(int id, const std::wstring& s);
    static LRESULT CALLBACK ButtonProc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR, DWORD_PTR self);
    static LRESULT CALLBACK EditProc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR, DWORD_PTR self);

    UINT dpi_ = 96;
    HFONT base_ = nullptr, medium_ = nullptr, small_ = nullptr, big_ = nullptr;
    HBRUSH bgBrush_ = CreateSolidBrush(kBg), cardBrush_ = CreateSolidBrush(kCard),
           fieldBrush_ = CreateSolidBrush(kField);
    std::wstring sid_ = CurrentUserSid();
    bool board_ = false, boardKnown_ = false;
    bool lock_ = true;
    int errorField_ = 0;
    BindProgress progress_;
    HANDLE cancel_ = nullptr;
    std::thread worker_;
    bool closing_ = false;
    HWND lastFocus_ = nullptr;
    RECT card_{}, pinBox_{}, passBox_{}, steps_{};
};

bool Window::Create(int x, int y, UINT dpi) {
    dpi_ = dpi;
    CreateWindowExW(0, kClass, kTitle, WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN, x,
                    y, S(kWidth), S(400), nullptr, nullptr, GetModuleHandleW(nullptr), this);
    if (!hwnd) return false;
    const BOOL dark = TRUE;
    DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &dark, sizeof dark);
    DwmSetWindowAttribute(hwnd, DWMWA_CAPTION_COLOR, &kBg, sizeof kBg);

    auto make = [&](const wchar_t* cls, const wchar_t* text, DWORD style, int id) {
        HWND h = CreateWindowExW(0, cls, text, WS_CHILD | style, 0, 0, 0, 0, hwnd,
                                 reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), GetModuleHandleW(nullptr), nullptr);
        if (!wcscmp(cls, L"BUTTON")) SetWindowSubclass(h, ButtonProc, 1, reinterpret_cast<DWORD_PTR>(this));
        if (!wcscmp(cls, L"EDIT")) SetWindowSubclass(h, EditProc, 1, reinterpret_cast<DWORD_PTR>(this));
        return h;
    };
    constexpr DWORD kStatic = SS_LEFT | SS_NOPREFIX;
    constexpr DWORD kBtn = BS_OWNERDRAW | WS_TABSTOP;
    constexpr DWORD kEdit = ES_PASSWORD | ES_AUTOHSCROLL | WS_TABSTOP;
    // Порядок создания задаёт порядок Tab.
    make(L"STATIC", L"", kStatic, idCardTitle);
    make(L"STATIC", L"", kStatic, idCardSub);
    make(L"STATIC", L"PIN платы", kStatic, idPinLabel);
    make(L"EDIT", L"", kEdit, idPin);
    make(L"BUTTON", L"Показать", kBtn, idPinShow);
    make(L"STATIC", L"Пароль Windows", kStatic, idPassLabel);
    make(L"EDIT", L"", kEdit, idPass);
    make(L"BUTTON", L"Показать", kBtn, idPassShow);
    make(L"STATIC", L"Которым входишь сейчас. Он останется на этом ПК, зашифрованный секретом платы.", kStatic, idPassHint);
    make(L"STATIC", L"", kStatic, idBig);
    make(L"STATIC", L"", kStatic, idSub);
    make(L"STATIC", L"", kStatic, idNote);
    make(L"BUTTON", L"Блокировать ПК, когда плата вынута", kBtn, idLock);
    make(L"STATIC", L"", kStatic, idError);
    make(L"BUTTON", L"", kBtn, idPrimary);
    make(L"BUTTON", L"", kBtn, idSecond);
    make(L"BUTTON", L"", kBtn, idDanger);
    for (int id : {idPin, idPass}) {
        SendMessageW(Ctl(id), EM_SETPASSWORDCHAR, L'•', 0);
        SendMessageW(Ctl(id), EM_SETLIMITTEXT, 127, 0);
    }
    SendMessageW(hwnd, WM_CHANGEUISTATE, MAKEWPARAM(UIS_SET, UISF_HIDEFOCUS | UISF_HIDEACCEL), 0);
    MakeFonts();
    const bool bound = IsBound();
    if (bound) lock_ = AgentEnabled();
    Go(bound ? View::Bound : View::Form);
    return true;
}

void Window::MakeFonts() {
    for (HFONT f : {base_, medium_, small_, big_})
        if (f) DeleteObject(f);
    auto font = [&](int px, const wchar_t* face) {
        return CreateFontW(-S(px), 0, 0, 0, FW_DONTCARE, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                           CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, face);
    };
    base_ = font(14, L"Geist");
    medium_ = font(14, L"Geist Medium");
    small_ = font(12, L"Geist");
    big_ = font(20, L"Geist SemiBold");
    for (HWND c = GetWindow(hwnd, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT)) {
        HFONT f = base_;
        switch (GetDlgCtrlID(c)) {
            case idCardTitle:
            case idPrimary:
            case idSecond:
            case idDanger: f = medium_; break;
            case idCardSub:
            case idPassHint:
            case idPinShow:
            case idPassShow: f = small_; break;
            case idBig: f = big_; break;
        }
        SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(f), FALSE);
    }
}

void Window::SetDpi(UINT dpi) {
    dpi_ = dpi;
    MakeFonts();
    Layout();
}

void Window::Text(int id, const std::wstring& s) {
    if (TextOf(Ctl(id)) != s) SetWindowTextW(Ctl(id), s.c_str());
}

void Window::Go(View v) {
    view = v;
    if (v != View::Form && v != View::Bound) Text(idError, L"");
    Refresh();
    HWND focus = v == View::Form ? Ctl(TextOf(Ctl(idPin)).empty() ? idPin : idPass) : Ctl(idSecond);
    if (GetForegroundWindow() == hwnd || !IsWindowVisible(hwnd)) SetFocus(focus);
}

void Window::Refresh() {
    if (view == View::Bound) {
        const auto b = store::Load(sid_);
        const std::wstring date = b ? DateOf(b->created) : L"";
        Text(idCardTitle, L"Плата привязана");
        Text(idCardSub, date.empty() ? L"" : L"С " + date);
        Text(idNote, ProviderInstalled()
                         ? L"Заблокированный ПК открывает кнопка BOOT на плате. После включения понадобится ещё PIN. "
                           L"Вход по паролю остаётся."
                         : L"Плата проверена, но экран входа про неё ещё не знает. Запусти install.ps1.");
        Text(idSecond, L"Привязать заново");
        Text(idDanger, L"Отвязать");
    } else if (view == View::Form) {
        Text(idCardTitle, board_ ? L"Плата подключена" : boardKnown_ ? L"Плата не подключена" : L"Ищу плату");
        Text(idCardSub, board_ ? L"Нужны PIN, пароль и три нажатия" : L"Вставь её в USB");
        Text(idPrimary, L"Привязать плату");
        Text(idSecond, L"Отмена");
    } else if (view == View::Confirm) {
        Text(idBig, L"Отвязать плату?");
        Text(idSub, L"Сохранённый пароль сотрётся, входить придётся по паролю Windows.");
        Text(idDanger, L"Отвязать");
        Text(idSecond, L"Отмена");
    } else {
        const int t = progress_.touch;
        Text(idBig, progress_.waitDevice ? L"Вставь плату" : t ? L"Нажми BOOT на плате" : L"Проверяю пароль и PIN");
        Text(idSub, progress_.waitDevice ? L"Продолжу, как только она появится."
                    : t == 1             ? L"Плата горит жёлтым и ждёт. Создаю привязку."
                    : t == 2             ? L"Ещё раз. Шифрую пароль секретом платы."
                    : t == 3             ? L"Последний раз. Проверяю, что плата открывает пароль."
                                         : L"");
        Text(idSecond, L"Отмена");
    }
    const bool ready = board_ && !TextOf(Ctl(idPin)).empty() && !TextOf(Ctl(idPass)).empty();
    EnableWindow(Ctl(idPrimary), ready);
    Layout();
}

void Window::Layout() {
    std::map<int, RECT> at;
    const int left = S(kPad), width = S(kWidth - 2 * kPad);
    int y = S(8);
    HDC dc = GetDC(hwnd);
    auto measure = [&](int id, HFONT f, int w) {
        const std::wstring s = TextOf(Ctl(id));
        if (s.empty()) return 0;
        HGDIOBJ old = SelectObject(dc, f);
        RECT r{0, 0, w, 0};
        DrawTextW(dc, s.c_str(), -1, &r, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX | DT_EXPANDTABS);
        SelectObject(dc, old);
        return static_cast<int>(r.bottom);
    };
    auto put = [&](int id, int x, int top, int w, int h) { at[id] = {x, top, x + w, top + h}; };
    auto text = [&](int id, HFONT f, int gap) {
        const int h = measure(id, f, width);
        if (!h) return;
        put(id, left, y, width, h);
        y += h + S(gap);
    };
    card_ = pinBox_ = passBox_ = steps_ = {};

    auto card = [&] {
        const int tx = left + S(38), tw = width - S(38) - S(12);
        const int h1 = measure(idCardTitle, medium_, tw), h2 = measure(idCardSub, small_, tw);
        const int gap = h2 ? S(2) : 0;
        card_ = {left, y, left + width, y + h1 + gap + h2 + S(24)};
        put(idCardTitle, tx, y + S(12), tw, h1);
        if (h2) put(idCardSub, tx, y + S(12) + h1 + gap, tw, h2);
        y = card_.bottom + S(20);
    };
    TEXTMETRICW tm{};
    HGDIOBJ old = SelectObject(dc, base_);
    GetTextMetricsW(dc, &tm);
    SelectObject(dc, small_);
    SIZE show{};
    GetTextExtentPoint32W(dc, L"Показать", 8, &show);
    SelectObject(dc, old);
    auto field = [&](int label, int edit, int button, RECT& box) {
        text(label, base_, 6);
        box = {left, y, left + width, y + S(kCtl)};
        const int bw = show.cx + S(16), h = tm.tmHeight;
        put(edit, left + S(12), y + (S(kCtl) - h) / 2, width - S(12) - bw - S(8), h);
        put(button, box.right - bw - S(4), y + S(4), bw, S(kCtl) - S(8));
        y = box.bottom;
    };

    if (view == View::Form) {
        card();
        field(idPinLabel, idPin, idPinShow, pinBox_);
        y += S(16);
        field(idPassLabel, idPass, idPassShow, passBox_);
        y += S(6);
        text(idPassHint, small_, 14);
        put(idLock, left - S(4), y, width + S(8), S(kCtl));  // поля нужны рамке фокуса
        y += S(kCtl) + S(14);
        text(idError, base_, 14);
        if (IsBound()) {
            const int half = (width - S(8)) / 2;
            put(idSecond, left, y, half, S(kCtl));
            put(idPrimary, left + width - half, y, half, S(kCtl));
        } else {
            put(idPrimary, left, y, width, S(kCtl));
        }
        y += S(kCtl);
    } else if (view == View::Bound) {
        card();
        text(idNote, base_, 14);
        put(idLock, left - S(4), y, width + S(8), S(kCtl));  // поля нужны рамке фокуса
        y += S(kCtl) + S(14);
        text(idError, base_, 14);
        const int half = (width - S(8)) / 2;
        put(idSecond, left, y, half, S(kCtl));
        put(idDanger, left + width - half, y, half, S(kCtl));
        y += S(kCtl);
    } else if (view == View::Progress) {
        y += S(8);
        steps_ = {left, y, left + width, y + S(4)};
        y += S(24);
        text(idBig, big_, 8);
        // Место под две строки держим всегда, чтобы окно не прыгало между шагами.
        const int h = tm.tmHeight * 2;
        put(idSub, left, y, width, h);
        y += h + S(24);
        put(idSecond, left, y, width, S(kCtl));
        y += S(kCtl);
    } else {
        y += S(8);
        text(idBig, big_, 8);
        text(idSub, base_, 24);
        const int half = (width - S(8)) / 2;
        put(idSecond, left, y, half, S(kCtl));
        put(idDanger, left + width - half, y, half, S(kCtl));
        y += S(kCtl);
    }
    ReleaseDC(hwnd, dc);
    y += S(kPad);

    for (HWND c = GetWindow(hwnd, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT)) {
        const auto it = at.find(GetDlgCtrlID(c));
        if (it == at.end()) {
            ShowWindow(c, SW_HIDE);
            continue;
        }
        const RECT& r = it->second;
        SetWindowPos(c, nullptr, r.left, r.top, r.right - r.left, r.bottom - r.top,
                     SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW | SWP_NOCOPYBITS);
    }
    RECT r{0, 0, S(kWidth), y};
    AdjustWindowRectExForDpi(&r, static_cast<DWORD>(GetWindowLongPtrW(hwnd, GWL_STYLE)), FALSE, 0, dpi_);
    SetWindowPos(hwnd, nullptr, 0, 0, r.right - r.left, r.bottom - r.top, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
    RedrawWindow(hwnd, nullptr, nullptr, RDW_INVALIDATE | RDW_ALLCHILDREN);
}

void Window::Paint() {
    PAINTSTRUCT ps;
    HDC screen = BeginPaint(hwnd, &ps);
    RECT client;
    GetClientRect(hwnd, &client);
    HDC dc = CreateCompatibleDC(screen);
    HBITMAP bmp = CreateCompatibleBitmap(screen, client.right, client.bottom);
    HGDIOBJ old = SelectObject(dc, bmp);
    FillRect(dc, &client, bgBrush_);
    if (!IsRectEmpty(&card_)) {
        Round(dc, card_, static_cast<float>(S(8)), kCard);
        const int d = S(10), cx = card_.left + S(14), cy = (card_.top + card_.bottom - d) / 2;
        const RECT dot{cx, cy, cx + d, cy + d};
        Round(dc, dot, static_cast<float>(d), view == View::Bound || board_ ? kGood : kWarn);
    }
    const HWND focus = GetFocus();
    for (const auto& [id, box] : {std::pair{int{idPin}, &pinBox_}, std::pair{int{idPass}, &passBox_}}) {
        if (IsRectEmpty(box)) continue;
        const bool on = focus == Ctl(id);
        const COLORREF line = errorField_ == id ? kBad : on ? kAccent : kLine;
        Round(dc, *box, static_cast<float>(S(6)), kField, line, static_cast<float>(on || errorField_ == id ? std::max(S(3) / 2, 1) : 1));
    }
    if (!IsRectEmpty(&steps_)) {
        const int gap = S(6), w = (steps_.right - steps_.left - gap * (kBindTouches - 1)) / kBindTouches;
        for (int i = 0; i < kBindTouches; ++i) {
            const int x = steps_.left + i * (w + gap);
            const RECT r{x, steps_.top, x + w, steps_.bottom};
            const int now = progress_.touch;
            Round(dc, r, static_cast<float>(S(2)), i + 1 < now ? kGood : i + 1 == now ? kWarn : kLine);
        }
    }
    BitBlt(screen, 0, 0, client.right, client.bottom, dc, 0, 0, SRCCOPY);
    SelectObject(dc, old);
    DeleteObject(bmp);
    DeleteDC(dc);
    EndPaint(hwnd, &ps);
}

void Window::DrawButton(const DRAWITEMSTRUCT& d) {
    const int id = static_cast<int>(d.CtlID);
    const int w = d.rcItem.right, h = d.rcItem.bottom;
    const bool inField = id == idPinShow || id == idPassShow;
    const bool off = d.itemState & ODS_DISABLED, down = d.itemState & ODS_SELECTED;
    const bool hover = hoverId == id && !off;
    const bool ring = (d.itemState & ODS_FOCUS) && !(d.itemState & ODS_NOFOCUSRECT);
    const COLORREF under = inField ? kField : kBg;

    HDC dc = CreateCompatibleDC(d.hDC);
    HBITMAP bmp = CreateCompatibleBitmap(d.hDC, w, h);
    HGDIOBJ oldBmp = SelectObject(dc, bmp);
    RECT r{0, 0, w, h};
    FillRect(dc, &r, inField ? fieldBrush_ : bgBrush_);
    SetBkMode(dc, TRANSPARENT);
    const std::wstring label = TextOf(d.hwndItem);
    const float radius = static_cast<float>(S(inField ? 4 : 6));
    auto lift = [&](COLORREF c) {
        c = down ? Mix(c, RGB(0, 0, 0), 0.18f) : hover ? Mix(c, RGB(255, 255, 255), 0.08f) : c;
        return off ? Mix(under, c, 0.4f) : c;
    };

    COLORREF color = kText;
    HFONT font = medium_;
    UINT align = DT_CENTER;
    RECT textRect = r;
    if (id == idLock) {
        font = base_;
        align = DT_LEFT;
        const int tw = S(36), th = S(20), ty = (h - th) / 2;
        const int right = w - S(4);
        const RECT track{right - tw, ty, right, ty + th};
        Round(dc, track, static_cast<float>(th) / 2, lift(lock_ ? kAccent : RGB(0x4A, 0x4A, 0x4A)));
        const int k = S(14), pad = (th - k) / 2, kx = lock_ ? right - pad - k : right - tw + pad;
        const RECT knob{kx, ty + pad, kx + k, ty + pad + k};
        Round(dc, knob, static_cast<float>(k) / 2, RGB(0xF2, 0xF2, 0xF2));
        if (ring) {
            const int o = S(4);
            const RECT around{track.left - o, track.top - o, track.right + o, track.bottom + o};
            Round(dc, around, static_cast<float>(th) / 2 + o, CLR_INVALID, kFocus, static_cast<float>(std::max(S(2), 2)));
        }
        textRect.left += S(4);
        textRect.right = track.left - S(12);
    } else if (inField) {
        font = small_;
        color = hover || down ? kText : kDim;
        if (hover || down) Round(dc, r, radius, lift(RGB(0x24, 0x24, 0x24)));
    } else {
        const bool primary = id == idPrimary || (id == idDanger && view == View::Confirm);
        const COLORREF fill = id == idPrimary                                 ? kAccent
                              : id == idDanger && view == View::Confirm ? RGB(0xB4, 0x3A, 0x34)
                                                                              : kButton;
        Round(dc, r, radius, lift(fill));
        color = primary ? RGB(0xFF, 0xFF, 0xFF) : id == idDanger ? kBad : kText;
        if (off) color = Mix(under, color, 0.45f);
    }
    if (ring && id != idLock) {
        const float pen = static_cast<float>(std::max(S(2), 2));
        Round(dc, r, radius, CLR_INVALID, kFocus, pen);
    }
    SetTextColor(dc, color);
    HGDIOBJ oldFont = SelectObject(dc, font);
    DrawTextW(dc, label.c_str(), -1, &textRect, align | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
    SelectObject(dc, oldFont);
    BitBlt(d.hDC, 0, 0, w, h, dc, 0, 0, SRCCOPY);
    SelectObject(dc, oldBmp);
    DeleteObject(bmp);
    DeleteDC(dc);
}

LRESULT CALLBACK Window::ButtonProc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR, DWORD_PTR self) {
    auto* me = reinterpret_cast<Window*>(self);
    const int id = GetDlgCtrlID(h);
    switch (m) {
        case WM_ERASEBKGND: return 1;
        case WM_MOUSEMOVE:
            if (me->hoverId != id) {
                me->hoverId = id;
                TRACKMOUSEEVENT t{sizeof t, TME_LEAVE, h, 0};
                TrackMouseEvent(&t);
                InvalidateRect(h, nullptr, FALSE);
            }
            break;
        case WM_MOUSELEAVE:
            if (me->hoverId == id) me->hoverId = 0;
            InvalidateRect(h, nullptr, FALSE);
            break;
        case WM_LBUTTONDBLCLK: m = WM_LBUTTONDOWN; break;  // частые щелчки по переключателю не теряются
    }
    return DefSubclassProc(h, m, w, l);
}

LRESULT CALLBACK Window::EditProc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR, DWORD_PTR) {
    // Скрытый пароль не должен уходить в буфер обмена; показанный копируется как обычно.
    if ((m == WM_COPY || m == WM_CUT) && SendMessageW(h, EM_GETPASSWORDCHAR, 0, 0)) return 0;
    return DefSubclassProc(h, m, w, l);
}

void Window::Fail(const std::wstring& text, int field) {
    errorField_ = field;
    Text(idError, text);
    Layout();
    if (field && GetForegroundWindow() == hwnd) {
        SetFocus(Ctl(field));
        SendMessageW(Ctl(field), EM_SETSEL, 0, -1);
    }
}

void Window::SetBoard(bool present) {
    if (boardKnown_ && board_ == present) return;
    board_ = present;
    boardKnown_ = true;
    if (view == View::Form) Refresh();
}

void Window::ShowProgress(BindProgress p) {
    progress_ = p;
    if (view == View::Progress) Refresh();
}

void Window::ToggleShow(int edit, int button) {
    HWND e = Ctl(edit);
    const bool hidden = SendMessageW(e, EM_GETPASSWORDCHAR, 0, 0) != 0;
    SendMessageW(e, EM_SETPASSWORDCHAR, hidden ? 0 : L'•', 0);
    InvalidateRect(e, nullptr, TRUE);
    Text(button, hidden ? L"Скрыть" : L"Показать");
}

void Window::ClearSecrets() {
    for (int id : {idPin, idPass}) {
        const std::wstring blank(static_cast<size_t>(GetWindowTextLengthW(Ctl(id))), L' ');
        SetWindowTextW(Ctl(id), blank.c_str());
        SetWindowTextW(Ctl(id), L"");
        SendMessageW(Ctl(id), EM_EMPTYUNDOBUFFER, 0, 0);
        if (!SendMessageW(Ctl(id), EM_GETPASSWORDCHAR, 0, 0)) ToggleShow(id, id == idPin ? idPinShow : idPassShow);
    }
}

void Window::StartBind() {
    if (worker_.joinable()) return;
    errorField_ = 0;
    Text(idError, L"");
    progress_ = {};
    cancel_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!cancel_) return;
    worker_ = std::thread([hwnd = hwnd, cancel = cancel_, sid = sid_, pin = TextOf(Ctl(idPin)),
                           pass = TextOf(Ctl(idPass))]() mutable {
        auto r = std::make_unique<BindResult>();
        try {
            *r = Bind(sid, pin, pass, cancel, [&](BindProgress p) {
                PostMessageW(hwnd, WM_BIND_PROGRESS, static_cast<WPARAM>(p.touch), p.waitDevice);
            });
        } catch (...) {
            r->err = BindError::Store;
        }
        Wipe(pin);
        Wipe(pass);
        if (PostMessageW(hwnd, WM_BIND_DONE, 0, reinterpret_cast<LPARAM>(r.get()))) r.release();
    });
    Go(View::Progress);
}

void Window::Done(std::unique_ptr<BindResult> r) {
    if (worker_.joinable()) worker_.join();
    CloseHandle(cancel_);
    cancel_ = nullptr;
    if (closing_) {
        DestroyWindow(hwnd);
        return;
    }
    if (r->err == BindError::None) {
        ClearSecrets();
        const bool agent = EnableAgent(lock_);
        Go(View::Bound);
        if (!agent) Fail(L"Плата привязана, но слежение за ней не включилось. Щёлкни переключатель ещё раз.");
        lock_ = AgentEnabled();
        FlashWindow(hwnd, GetForegroundWindow() != hwnd);
        return;
    }
    Go(View::Form);
    switch (r->err) {
        case BindError::Cancelled: return;
        case BindError::WrongPassword: return Fail(L"Пароль Windows не подошёл.", idPass);
        case BindError::AccountLocked:
            return Fail(L"Windows временно закрыла вход из-за неверных паролей. Подожди 10 минут.", idPass);
        case BindError::PasswordRefused:
            return Fail(L"Windows не приняла пароль, код " + std::to_wstring(r->code) + L".", idPass);
        case BindError::NotStable:
            return Fail(L"Плата выдала другой секрет, привязка не сохранена. Попробуй ещё раз.");
        case BindError::Store: return Fail(L"Не получилось записать привязку в реестр.");
        default: break;
    }
    switch (r->fido) {
        case FidoError::PinInvalid:
            return Fail(r->pinRetries >= 0 ? L"PIN не подошёл, осталось: " + Attempts(r->pinRetries) + L"."
                                           : L"PIN не подошёл.",
                        idPin);
        case FidoError::PinAuthBlocked:
            return Fail(L"Три неверных PIN подряд. Вынь плату, вставь снова и повтори.", idPin);
        case FidoError::PinBlocked: return Fail(L"PIN заблокирован: попытки кончились. Поможет только сброс платы.");
        case FidoError::PinNotSet:
            return Fail(L"На плате нет PIN. Задай его: Параметры, Учётные записи, Варианты входа, Ключ безопасности.");
        case FidoError::Unsupported: return Fail(L"Эта плата не умеет hmac-secret, привязать её нельзя.");
        case FidoError::TouchTimeout: return Fail(L"Кнопку не нажали вовремя. Попробуй ещё раз.");
        case FidoError::NoDevice: return Fail(L"Плата пропала. Вставь её и попробуй ещё раз.");
        case FidoError::Denied: return Fail(L"Плата отказала. Закрой программы, которые с ней работают, и повтори.");
        default: {
            wchar_t s[96];
            swprintf_s(s, L"Плата ответила непонятно, код 0x%02lX. Вынь её, вставь и повтори.", r->code);
            return Fail(s);
        }
    }
}

void Window::Command(int id, int code) {
    if (id == idPin || id == idPass) {
        if (code == EN_SETFOCUS || code == EN_KILLFOCUS) InvalidateRect(hwnd, id == idPin ? &pinBox_ : &passBox_, FALSE);
        if (code == EN_CHANGE && view == View::Form) {
            if (errorField_ == id) {
                errorField_ = 0;
                InvalidateRect(hwnd, id == idPin ? &pinBox_ : &passBox_, FALSE);
            }
            EnableWindow(Ctl(idPrimary), board_ && GetWindowTextLengthW(Ctl(idPin)) && GetWindowTextLengthW(Ctl(idPass)));
        }
        return;
    }
    if (code != BN_CLICKED) return;
    switch (id) {
        case IDOK: {  // Enter
            const int focus = GetDlgCtrlID(GetFocus());
            if (focus == idPrimary || focus == idSecond || focus == idDanger || focus == idLock || focus == idPinShow ||
                focus == idPassShow)
                return Command(focus, BN_CLICKED);
            if (focus == idPin && !GetWindowTextLengthW(Ctl(idPass))) {
                SetFocus(Ctl(idPass));
                return;
            }
            if (view == View::Form && IsWindowEnabled(Ctl(idPrimary))) StartBind();
            return;
        }
        case IDCANCEL:  // Esc
            if (view == View::Progress || view == View::Confirm || (view == View::Form && IsBound()))
                Command(idSecond, BN_CLICKED);
            return;
        case idPinShow: return ToggleShow(idPin, idPinShow);
        case idPassShow: return ToggleShow(idPass, idPassShow);
        case idLock:
            lock_ = !lock_;
            if (view == View::Bound) {
                const bool ok = EnableAgent(lock_);
                lock_ = AgentEnabled();
                Fail(ok ? L"" : L"Не получилось изменить автозапуск.");
            }
            InvalidateRect(Ctl(idLock), nullptr, FALSE);
            return;
        case idPrimary: return StartBind();
        case idDanger:
            if (view == View::Bound) return Go(View::Confirm);
            if (view == View::Confirm) {
                const bool ok = Unbind(sid_);
                lock_ = true;
                Go(ok ? View::Form : View::Bound);
                if (!ok) Fail(L"Не получилось стереть привязку из реестра.");
            }
            return;
        case idSecond:
            if (view == View::Progress) {
                if (cancel_) SetEvent(cancel_);
                EnableWindow(Ctl(idSecond), FALSE);
                return;
            }
            if (view == View::Bound) {
                Text(idError, L"");
                return Go(View::Form);
            }
            ClearSecrets();
            errorField_ = 0;
            Text(idError, L"");
            return Go(View::Bound);
    }
}

LRESULT CALLBACK Window::Proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    if (m == WM_NCCREATE) {
        auto* me = static_cast<Window*>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams);
        me->hwnd = h;
        SetWindowLongPtrW(h, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(me));
    }
    auto* me = reinterpret_cast<Window*>(GetWindowLongPtrW(h, GWLP_USERDATA));
    return me ? me->Handle(m, w, l) : DefWindowProcW(h, m, w, l);
}

LRESULT Window::Handle(UINT m, WPARAM w, LPARAM l) {
    switch (m) {
        case WM_ERASEBKGND: return 1;
        case WM_PAINT: Paint(); return 0;
        case WM_DRAWITEM: DrawButton(*reinterpret_cast<const DRAWITEMSTRUCT*>(l)); return TRUE;
        case WM_COMMAND: Command(LOWORD(w), HIWORD(w)); return 0;
        case WM_CTLCOLOREDIT:
            SetTextColor(reinterpret_cast<HDC>(w), kText);
            SetBkColor(reinterpret_cast<HDC>(w), kField);
            return reinterpret_cast<LRESULT>(fieldBrush_);
        case WM_CTLCOLORSTATIC: {
            const int id = GetDlgCtrlID(reinterpret_cast<HWND>(l));
            const bool onCard = id == idCardTitle || id == idCardSub;
            SetTextColor(reinterpret_cast<HDC>(w),
                         id == idError                                                            ? kBad
                         : id == idCardSub || id == idPassHint || id == idSub || id == idNote ? kDim
                                                                                                  : kText);
            SetBkColor(reinterpret_cast<HDC>(w), onCard ? kCard : kBg);
            return reinterpret_cast<LRESULT>(onCard ? cardBrush_ : bgBrush_);
        }
        case WM_LBUTTONDOWN: {
            const POINT p{GET_X_LPARAM(l), GET_Y_LPARAM(l)};
            if (PtInRect(&pinBox_, p)) SetFocus(Ctl(idPin));
            else if (PtInRect(&passBox_, p)) SetFocus(Ctl(idPass));
            return 0;
        }
        case WM_SETCURSOR: {
            POINT p;
            GetCursorPos(&p);
            ScreenToClient(hwnd, &p);
            if (LOWORD(l) == HTCLIENT && reinterpret_cast<HWND>(w) == hwnd &&
                (PtInRect(&pinBox_, p) || PtInRect(&passBox_, p))) {
                SetCursor(LoadCursorW(nullptr, IDC_IBEAM));
                return TRUE;
            }
            break;
        }
        case WM_ACTIVATE:
            // Alt+Tab не должен терять фокус поля.
            if (LOWORD(w) == WA_INACTIVE) {
                lastFocus_ = GetFocus();
            } else if (lastFocus_ && IsWindowVisible(lastFocus_) && IsWindowEnabled(lastFocus_)) {
                SetFocus(lastFocus_);
                return 0;
            }
            break;
        case WM_DPICHANGED: {
            const auto* r = reinterpret_cast<const RECT*>(l);
            SetWindowPos(hwnd, nullptr, r->left, r->top, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
            SetDpi(LOWORD(w));
            return 0;
        }
        case WM_BIND_PROGRESS: ShowProgress({static_cast<int>(w), l != 0}); return 0;
        case WM_BIND_DONE:
            EnableWindow(Ctl(idSecond), TRUE);
            Done(std::unique_ptr<BindResult>(reinterpret_cast<BindResult*>(l)));
            return 0;
        case WM_BOARD: SetBoard(w != 0); return 0;
        case WM_RAISE:
            ShowWindow(hwnd, IsIconic(hwnd) ? SW_RESTORE : SW_SHOW);
            SetForegroundWindow(hwnd);
            return 0;
        case WM_CLOSE:
            if (worker_.joinable()) {
                // Недоделанная привязка ничего не сохранила: останавливаем плату и выходим.
                closing_ = true;
                SetEvent(cancel_);
                ShowWindow(hwnd, SW_HIDE);
                return 0;
            }
            DestroyWindow(hwnd);
            return 0;
        case WM_DESTROY:
            ClearSecrets();
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, m, w, l);
}

// Шрифты лежат в ресурсах, на диск и в систему ничего не ставим.
void LoadFonts() {
    for (int id : {IDR_GEIST_REGULAR, IDR_GEIST_MEDIUM, IDR_GEIST_SEMIBOLD}) {
        HRSRC r = FindResourceW(nullptr, MAKEINTRESOURCEW(id), RT_RCDATA);
        HGLOBAL g = r ? LoadResource(nullptr, r) : nullptr;
        void* p = g ? LockResource(g) : nullptr;
        DWORD n = 0;
        if (p) AddFontMemResourceEx(p, SizeofResource(nullptr, r), nullptr, &n);
    }
}

void RegisterMain() {
    WNDCLASSEXW c{sizeof c};
    c.lpfnWndProc = Window::Proc;
    c.hInstance = GetModuleHandleW(nullptr);
    c.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    c.hbrBackground = CreateSolidBrush(kBg);
    c.lpszClassName = kClass;
    c.hIcon = static_cast<HICON>(LoadImageW(c.hInstance, MAKEINTRESOURCEW(IDI_APP), IMAGE_ICON,
                                            GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), 0));
    c.hIconSm = static_cast<HICON>(LoadImageW(c.hInstance, MAKEINTRESOURCEW(IDI_APP), IMAGE_ICON,
                                              GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), 0));
    RegisterClassExW(&c);
}

// Тёмное системное меню у полей и заголовка; ординалы без имён, но неизменны с Windows 10 1903.
void DarkMenus() {
    HMODULE ux = LoadLibraryExW(L"uxtheme.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!ux) return;
    using SetMode = int(WINAPI*)(int);
    using Flush = void(WINAPI*)();
    if (auto f = reinterpret_cast<SetMode>(GetProcAddress(ux, MAKEINTRESOURCEA(135)))) f(2);
    if (auto f = reinterpret_cast<Flush>(GetProcAddress(ux, MAKEINTRESOURCEA(136)))) f();
}

DWORD CALLBACK OnHid(HCMNOTIFICATION, void* hwnd, CM_NOTIFY_ACTION, PCM_NOTIFY_EVENT_DATA, DWORD) {
    PostMessageW(static_cast<HWND>(hwnd), WM_BOARD, FidoDevice::AnyPresent(), 0);
    return ERROR_SUCCESS;
}

struct Startup {
    ULONG_PTR gdi = 0;
    Startup() {
        Gdiplus::GdiplusStartupInput in;
        Gdiplus::GdiplusStartup(&gdi, &in, nullptr);
        INITCOMMONCONTROLSEX cc{sizeof cc, ICC_STANDARD_CLASSES};
        InitCommonControlsEx(&cc);
        DarkMenus();
        LoadFonts();
        RegisterMain();
#ifdef PICO_FAKE
        store::UseTestRoot();
#endif
    }
    ~Startup() { Gdiplus::GdiplusShutdown(gdi); }
};

}  // namespace

bool RaiseExisting() {
    HWND h = FindWindowW(kClass, nullptr);
    if (!h) return false;
    DWORD pid = 0;
    GetWindowThreadProcessId(h, &pid);
    AllowSetForegroundWindow(pid);
    PostMessageW(h, WM_RAISE, 0, 0);
    return true;
}

int RunWindow() {
    Startup startup;
    Window win;
    POINT cursor{};
    GetCursorPos(&cursor);
    HMONITOR mon = MonitorFromPoint(cursor, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO mi{sizeof mi};
    GetMonitorInfoW(mon, &mi);
    if (!win.Create(mi.rcWork.left, mi.rcWork.top, 96)) return 1;
    win.SetDpi(GetDpiForWindow(win.hwnd));
    RECT r;
    GetWindowRect(win.hwnd, &r);
    SetWindowPos(win.hwnd, nullptr, (mi.rcWork.left + mi.rcWork.right - (r.right - r.left)) / 2,
                 (mi.rcWork.top + mi.rcWork.bottom - (r.bottom - r.top)) / 2, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
    ChangeWindowMessageFilterEx(win.hwnd, WM_RAISE, MSGFLT_ALLOW, nullptr);  // просьба из обычной копии
    win.SetBoard(FidoDevice::AnyPresent());

    CM_NOTIFY_FILTER filter{};
    filter.cbSize = sizeof filter;
    filter.FilterType = CM_NOTIFY_FILTER_TYPE_DEVICEINTERFACE;
    HidD_GetHidGuid(&filter.u.DeviceInterface.ClassGuid);
    HCMNOTIFICATION notify = nullptr;
    CM_Register_Notification(&filter, win.hwnd, OnHid, &notify);

    ShowWindow(win.hwnd, SW_SHOWNORMAL);
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (IsDialogMessageW(win.hwnd, &msg)) continue;
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (notify) CM_Unregister_Notification(notify);
    return 0;
}

#ifdef PICO_FAKE
namespace {

void Pump(DWORD ms) {
    const ULONGLONG end = GetTickCount64() + ms;
    do {
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        Sleep(5);
    } while (GetTickCount64() < end);
}

int g_shotErrors = 0;

void Shot(HWND h, const std::wstring& path) {
    Pump(60);
    RedrawWindow(h, nullptr, nullptr, RDW_INVALIDATE | RDW_UPDATENOW | RDW_ALLCHILDREN);
    Pump(120);
    RECT r;
    GetWindowRect(h, &r);
    HDC screen = GetDC(nullptr);
    HDC dc = CreateCompatibleDC(screen);
    HBITMAP bmp = CreateCompatibleBitmap(screen, r.right - r.left, r.bottom - r.top);
    HGDIOBJ old = SelectObject(dc, bmp);
    PrintWindow(h, dc, PW_RENDERFULLCONTENT);
    SelectObject(dc, old);
    const CLSID png{0x557cf406, 0x1a04, 0x11d3, {0x9a, 0x73, 0x00, 0x00, 0xf8, 0x1e, 0xf3, 0x2e}};
    if (const auto st = Gdiplus::Bitmap(bmp, nullptr).Save(path.c_str(), &png); st != Gdiplus::Ok) {
        wprintf(L"%s: status %d, error %lu\n", path.c_str(), static_cast<int>(st), GetLastError());
        ++g_shotErrors;
    }
    DeleteObject(bmp);
    DeleteDC(dc);
    ReleaseDC(nullptr, screen);
}

}  // namespace

int RunShots(const std::wstring& dir) {
    Startup startup;
    const std::wstring sid = CurrentUserSid();
    for (UINT dpi : {96u, 120u, 144u, 192u}) {
        store::Remove(sid);
        store::GuardClear();
        Window win;
        fake::touch = false;
        fake::present = false;
        if (!win.Create(-20000, -20000, dpi)) return 1;
        const std::wstring p = dir + L"\\" + std::to_wstring(dpi * 100 / 96) + L"-";
        const bool all = dpi == 96 || dpi == 144;
        ShowWindow(win.hwnd, SW_SHOWNOACTIVATE);
        win.SetBoard(false);
        if (all) Shot(win.hwnd, p + L"01-no-board.png");
        fake::present = true;
        win.SetBoard(true);
        SetWindowTextW(win.Ctl(idPin), L"000000");
        SetWindowTextW(win.Ctl(idPass), L"bad");
        SetFocus(win.Ctl(idPass));
        Shot(win.hwnd, p + L"02-filled.png");
        win.Command(idPrimary, BN_CLICKED);
        Pump(300);
        if (all) Shot(win.hwnd, p + L"03-bad-password.png");
        SetWindowTextW(win.Ctl(idPass), L"Пароль Windows 123");
        win.Command(idPassShow, BN_CLICKED);
        win.Command(idPrimary, BN_CLICKED);
        Pump(300);
        if (all) Shot(win.hwnd, p + L"04-bad-pin.png");
        SetWindowTextW(win.Ctl(idPin), L"123456");
        win.hoverId = idPrimary;
        if (all) Shot(win.hwnd, p + L"05-hover-shown.png");
        win.hoverId = 0;
        win.Command(idPrimary, BN_CLICKED);
        Pump(300);
        Shot(win.hwnd, p + L"06-touch.png");
        fake::present = false;
        Pump(900);
        if (all) Shot(win.hwnd, p + L"07-pulled.png");
        fake::present = true;
        if (win.view == View::Form) win.Command(idPrimary, BN_CLICKED);
        for (int i = 0; i < 40 && win.view == View::Progress; ++i) {
            fake::touch = true;
            Pump(100);
        }
        fake::touch = false;
        Shot(win.hwnd, p + L"08-bound.png");
        SendMessageW(win.hwnd, WM_CHANGEUISTATE, MAKEWPARAM(UIS_CLEAR, UISF_HIDEFOCUS), 0);
        SetFocus(win.Ctl(idLock));
        if (all) Shot(win.hwnd, p + L"09-focus.png");
        win.Command(idLock, BN_CLICKED);
        SetFocus(win.Ctl(idSecond));
        if (all) Shot(win.hwnd, p + L"10-lock-off.png");
        win.Command(idDanger, BN_CLICKED);
        Shot(win.hwnd, p + L"11-confirm.png");
        win.Command(idSecond, BN_CLICKED);
        win.Command(idSecond, BN_CLICKED);
        if (all) Shot(win.hwnd, p + L"12-rebind.png");
        win.Command(idSecond, BN_CLICKED);
        win.Command(idDanger, BN_CLICKED);
        win.Command(idDanger, BN_CLICKED);
        if (all) Shot(win.hwnd, p + L"13-unbound.png");
        EnableAgent(true);
        DestroyWindow(win.hwnd);
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {}
    }
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\PicoLogonTest");
    return g_shotErrors ? 2 : 0;
}
#endif

}  // namespace pl
