#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <windowsx.h>
#include <commctrl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <winhttp.h>
#include <wincrypt.h>
#include <string>
#include <vector>
#include <algorithm>
#include <set>
#include <cwctype>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")

struct App {
    std::wstring name;
    std::wstring publisher;
    std::wstring version;
    std::wstring location;
    std::wstring uninstall;
    std::wstring risk;
    std::wstring reason;
    std::wstring drive;
    std::wstring sizeText;
    bool portable = false;
};

HWND g_hwnd = nullptr;
HWND g_list = nullptr;
HWND g_search = nullptr;
HWND g_detail = nullptr;
HWND g_hideDoNotDelete = nullptr;
const wchar_t* APP_VERSION = L"1.4";
const UINT WM_UNINSTALL_DONE = WM_APP + 1;
std::vector<App> g_apps;
std::vector<App> g_filtered;
bool g_portableMode = false;
App g_lastUninstalled;
bool g_hasLastUninstalled = false;

enum ControlId {
    ID_REFRESH = 1001,
    ID_UNINSTALL,
    ID_OPEN_FOLDER,
    ID_CLEAN_TEMP,
    ID_EMPTY_RECYCLE,
    ID_SCAN_PORTABLE,
    ID_RESTORE_POINT,
    ID_SEARCH,
    ID_LIST,
    ID_HIDE_DO_NOT_DELETE,
    ID_CHECK_UPDATE,
    ID_RESIDUE
};

std::wstring Lower(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c){ return (wchar_t)towlower(c); });
    return s;
}

bool ContainsAny(const std::wstring& text, const std::vector<std::wstring>& patterns) {
    for (auto& p : patterns) if (text.find(p) != std::wstring::npos) return true;
    return false;
}

std::wstring FormatSize(long long bytes) {
    if (bytes < 0) return L"未知";
    wchar_t buf[64];
    if (bytes < 1024) swprintf(buf, 64, L"%lld B", bytes);
    else if (bytes < 1024 * 1024) swprintf(buf, 64, L"%.1f KB", bytes / 1024.0);
    else if (bytes < 1024LL * 1024 * 1024) swprintf(buf, 64, L"%.1f MB", bytes / 1048576.0);
    else swprintf(buf, 64, L"%.2f GB", bytes / 1073741824.0);
    return buf;
}

std::wstring DriveOf(const std::wstring& path) {
    if (path.size() >= 2 && iswalpha(path[0]) && path[1] == L':') {
        std::wstring d;
        d.push_back((wchar_t)towupper(path[0]));
        d.push_back(L':');
        return d;
    }
    return L"未知";
}

void Classify(App& app, DWORD systemComponent) {
    std::wstring text = Lower(app.name + L" " + app.publisher + L" " + app.location);
    std::vector<std::wstring> doNot = {
        L"microsoft visual c++", L"visual c++", L".net framework", L".net runtime",
        L"windows sdk", L"webview2", L"directx", L"driver", L"驱动",
        L"microsoft windows", L"security update", L"hotfix"
    };
    if (systemComponent == 1 || ContainsAny(text, doNot)) {
        app.risk = L"不要删";
        app.reason = L"系统组件、驱动或运行库，删了可能导致软件或硬件不能用。";
        return;
    }
    if (app.uninstall.empty()) {
        app.risk = L"疑似残留";
        app.reason = L"没有官方卸载命令，可能是残留记录，先不要直接删文件。";
        return;
    }
    std::vector<std::wstring> caution = {
        L"microsoft office", L"microsoft 365", L"onedrive", L"microsoft teams",
        L"python", L"java", L"node.js", L"git", L"visual studio", L"sql server",
        L"mysql", L"postgresql", L"docker", L"vmware", L"virtualbox",
        L"antivirus", L"杀毒", L"防火墙", L"microsoft"
    };
    if (ContainsAny(text, caution)) {
        app.risk = L"谨慎";
        app.reason = L"可能是常用工具、开发环境、安全软件或微软软件，确认不用了再卸载。";
        return;
    }
    app.risk = L"一般可卸载";
    app.reason = L"普通应用软件，不用时可通过官方卸载程序卸载。";
}

std::wstring RegString(HKEY key, const wchar_t* name) {
    wchar_t buf[4096];
    DWORD type = 0;
    DWORD size = sizeof(buf);
    if (RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<LPBYTE>(buf), &size) == ERROR_SUCCESS) {
        if (type == REG_SZ || type == REG_EXPAND_SZ) {
            buf[4095] = L'\0';
            if (type == REG_EXPAND_SZ) {
                wchar_t expanded[4096];
                ExpandEnvironmentStringsW(buf, expanded, 4096);
                return expanded;
            }
            return buf;
        }
    }
    return L"";
}

DWORD RegDword(HKEY key, const wchar_t* name, bool& found) {
    DWORD value = 0, type = 0, size = sizeof(value);
    found = RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<LPBYTE>(&value), &size) == ERROR_SUCCESS && type == REG_DWORD;
    return value;
}

void ScanRegistry(HKEY hive, const wchar_t* path, std::set<std::wstring>& seen) {
    HKEY root = nullptr;
    if (RegOpenKeyExW(hive, path, 0, KEY_READ, &root) != ERROR_SUCCESS) return;
    DWORD index = 0;
    wchar_t subName[512];
    while (true) {
        DWORD len = 512;
        LONG r = RegEnumKeyExW(root, index++, subName, &len, nullptr, nullptr, nullptr, nullptr);
        if (r != ERROR_SUCCESS) break;
        HKEY sub = nullptr;
        if (RegOpenKeyExW(root, subName, 0, KEY_READ, &sub) != ERROR_SUCCESS) continue;
        App app;
        app.name = RegString(sub, L"DisplayName");
        if (!app.name.empty()) {
            app.publisher = RegString(sub, L"Publisher");
            app.version = RegString(sub, L"DisplayVersion");
            app.location = RegString(sub, L"InstallLocation");
            app.uninstall = RegString(sub, L"UninstallString");
            bool foundSize = false, foundSys = false;
            DWORD sizeKB = RegDword(sub, L"EstimatedSize", foundSize);
            DWORD sys = RegDword(sub, L"SystemComponent", foundSys);
            app.sizeText = foundSize ? FormatSize((long long)sizeKB * 1024) : L"未知";
            app.drive = DriveOf(app.location);
            Classify(app, foundSys ? sys : 0);
            std::wstring identity = Lower(app.name + L"|" + app.version + L"|" + app.publisher + L"|" + app.location);
            if (!seen.count(identity)) {
                seen.insert(identity);
                g_apps.push_back(app);
            }
        }
        RegCloseKey(sub);
    }
    RegCloseKey(root);
}

int RiskOrder(const std::wstring& risk) {
    if (risk == L"不要删") return 0;
    if (risk == L"谨慎") return 1;
    if (risk == L"一般可卸载") return 2;
    if (risk == L"疑似残留") return 3;
    return 4;
}

void RefreshList() {
    wchar_t keywordBuf[512] = {};
    GetWindowTextW(g_search, keywordBuf, 512);
    std::wstring keyword = Lower(keywordBuf);
    g_filtered.clear();
    bool hideDoNotDelete = !g_portableMode && g_hideDoNotDelete && SendMessageW(g_hideDoNotDelete, BM_GETCHECK, 0, 0) == BST_CHECKED;
    for (auto& app : g_apps) {
        if (hideDoNotDelete && app.risk == L"不要删") continue;
        if (keyword.empty() || Lower(app.name).find(keyword) != std::wstring::npos || Lower(app.publisher).find(keyword) != std::wstring::npos) {
            g_filtered.push_back(app);
        }
    }
    ListView_DeleteAllItems(g_list);
    for (size_t i = 0; i < g_filtered.size(); ++i) {
        auto& app = g_filtered[i];
        LVITEMW item = {};
        item.mask = LVIF_TEXT;
        item.iItem = (int)i;
        item.pszText = const_cast<LPWSTR>(app.risk.c_str());
        ListView_InsertItem(g_list, &item);
        ListView_SetItemText(g_list, (int)i, 1, const_cast<LPWSTR>(app.name.c_str()));
        ListView_SetItemText(g_list, (int)i, 2, const_cast<LPWSTR>(app.drive.c_str()));
        ListView_SetItemText(g_list, (int)i, 3, const_cast<LPWSTR>(app.sizeText.c_str()));
        ListView_SetItemText(g_list, (int)i, 4, const_cast<LPWSTR>(app.version.c_str()));
        ListView_SetItemText(g_list, (int)i, 5, const_cast<LPWSTR>(app.publisher.c_str()));
        ListView_SetItemText(g_list, (int)i, 6, const_cast<LPWSTR>(app.location.c_str()));
    }
}

void ScanApps() {
    g_portableMode = false;
    g_apps.clear();
    std::set<std::wstring> seen;
    ScanRegistry(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", seen);
    ScanRegistry(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall", seen);
    ScanRegistry(HKEY_CURRENT_USER, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", seen);
    ScanRegistry(HKEY_CURRENT_USER, L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall", seen);
    std::sort(g_apps.begin(), g_apps.end(), [](const App& a, const App& b){
        int ra = RiskOrder(a.risk), rb = RiskOrder(b.risk);
        if (ra != rb) return ra < rb;
        return Lower(a.name) < Lower(b.name);
    });
    RefreshList();
    std::wstring msg = L"扫描完成，共找到 " + std::to_wstring(g_apps.size()) + L" 个软件，当前显示 " + std::to_wstring(g_filtered.size()) + L" 个。\r\n“不要删”的软件默认隐藏；取消勾选“隐藏”可以显示。黄色谨慎，绿色一般可卸载，紫色疑似残留。";
    SetWindowTextW(g_detail, msg.c_str());
}

App* SelectedApp() {
    int index = ListView_GetNextItem(g_list, -1, LVNI_SELECTED);
    if (index < 0 || index >= (int)g_filtered.size()) return nullptr;
    return &g_filtered[index];
}

void DeleteFolderContents(const std::wstring& folder) {
    if (folder.empty()) return;
    std::wstring pattern = folder;
    if (pattern.back() != L'\\') pattern += L"\\";
    pattern += L"*";
    WIN32_FIND_DATAW data;
    HANDLE h = FindFirstFileW(pattern.c_str(), &data);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        std::wstring name = data.cFileName;
        if (name == L"." || name == L"..") continue;
        std::wstring path = folder + L"\\" + name;
        if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            DeleteFolderContents(path);
            RemoveDirectoryW(path.c_str());
        } else {
            SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
            DeleteFileW(path.c_str());
        }
    } while (FindNextFileW(h, &data));
    FindClose(h);
}

std::wstring Env(const wchar_t* name) {
    wchar_t buf[4096];
    DWORD n = GetEnvironmentVariableW(name, buf, 4096);
    if (n == 0 || n >= 4096) return L"";
    return buf;
}

void ScanPortableFolder(const std::wstring& folder, int depth) {
    if (depth > 8 || g_apps.size() >= 2000) return;
    std::wstring pattern = folder + L"\\*";
    WIN32_FIND_DATAW data;
    HANDLE h = FindFirstFileW(pattern.c_str(), &data);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        std::wstring name = data.cFileName;
        if (name == L"." || name == L"..") continue;
        std::wstring path = folder + L"\\" + name;
        if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (Lower(path).find(L"\\windows\\") == std::wstring::npos) ScanPortableFolder(path, depth + 1);
        } else {
            std::wstring lowerName = Lower(name);
            if (lowerName.size() > 4 && lowerName.substr(lowerName.size() - 4) == L".exe" &&
                lowerName.rfind(L"unins", 0) != 0 && lowerName.rfind(L"uninstall", 0) != 0 &&
                lowerName.rfind(L"setup", 0) != 0 && lowerName.rfind(L"install", 0) != 0) {
                App app;
                app.name = name.substr(0, name.size() - 4);
                app.location = path;
                app.drive = DriveOf(path);
                long long size = ((long long)data.nFileSizeHigh << 32) | data.nFileSizeLow;
                app.sizeText = FormatSize(size);
                app.risk = L"便携软件";
                app.reason = L"没有官方卸载程序。确认不用后，建议先把整个软件文件夹移到回收站，观察几天没问题再清空。";
                app.portable = true;
                g_apps.push_back(app);
            }
        }
    } while (FindNextFileW(h, &data));
    FindClose(h);
}

HWND MakeButton(HWND parent, const wchar_t* text, int x, int y, int w, int id) {
    return CreateWindowExW(0, L"BUTTON", text, WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        x, y, w, 34, parent, (HMENU)(INT_PTR)id, GetModuleHandleW(nullptr), nullptr);
}

struct UninstallJob {
    HWND hwnd;
    std::wstring command;
};

DWORD WINAPI UninstallThread(LPVOID param) {
    UninstallJob* job = reinterpret_cast<UninstallJob*>(param);
    std::wstring cmdLine = L"cmd.exe /c " + job->command;
    STARTUPINFOW si = {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi = {};
    BOOL ok = CreateProcessW(nullptr, &cmdLine[0], nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi);
    if (ok) {
        WaitForSingleObject(pi.hProcess, INFINITE);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    PostMessageW(job->hwnd, WM_UNINSTALL_DONE, ok ? 1 : 0, 0);
    delete job;
    return 0;
}

bool HttpDownload(const std::wstring& url, std::string& out) {
    URL_COMPONENTSW parts = {};
    parts.dwStructSize = sizeof(parts);
    wchar_t host[256] = {};
    wchar_t path[4096] = {};
    parts.lpszHostName = host;
    parts.dwHostNameLength = 256;
    parts.lpszUrlPath = path;
    parts.dwUrlPathLength = 4096;
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &parts)) return false;
    HINTERNET session = WinHttpOpen(L"WindowsCleaner/1.2", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) return false;
    HINTERNET connect = WinHttpConnect(session, host, parts.nPort, 0);
    if (!connect) { WinHttpCloseHandle(session); return false; }
    DWORD flags = (parts.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET request = WinHttpOpenRequest(connect, L"GET", path, nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    bool ok = false;
    if (request) {
        WinHttpAddRequestHeaders(request, L"Accept: application/vnd.github+json\r\nUser-Agent: WindowsCleaner", (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD);
        if (WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
            WinHttpReceiveResponse(request, nullptr)) {
            DWORD status = 0, statusSize = sizeof(status);
            WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize, WINHTTP_NO_HEADER_INDEX);
            if (status >= 200 && status < 300) {
                ok = true;
                while (true) {
                    DWORD available = 0;
                    if (!WinHttpQueryDataAvailable(request, &available) || available == 0) break;
                    std::string chunk(available, '\0');
                    DWORD read = 0;
                    if (!WinHttpReadData(request, &chunk[0], available, &read) || read == 0) break;
                    out.append(chunk.data(), read);
                }
            }
        }
        WinHttpCloseHandle(request);
    }
    WinHttpCloseHandle(connect);
    WinHttpCloseHandle(session);
    return ok;
}

std::string JsonStringAfter(const std::string& json, const std::string& key, size_t start = 0) {
    std::string pattern = "\"" + key + "\"";
    size_t pos = json.find(pattern, start);
    if (pos == std::string::npos) return "";
    pos = json.find(':', pos + pattern.size());
    if (pos == std::string::npos) return "";
    pos = json.find('"', pos);
    if (pos == std::string::npos) return "";
    size_t end = json.find('"', pos + 1);
    if (end == std::string::npos) return "";
    return json.substr(pos + 1, end - pos - 1);
}

std::wstring Utf8ToWide(const std::string& text) {
    if (text.empty()) return L"";
    int len = MultiByteToWideChar(CP_UTF8, 0, text.c_str(), (int)text.size(), nullptr, 0);
    std::wstring result(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, text.c_str(), (int)text.size(), &result[0], len);
    return result;
}

int CompareVersions(const std::wstring& a, const std::wstring& b) {
    auto parse = [](const std::wstring& v) {
        std::vector<int> parts;
        std::wstring current;
        for (wchar_t c : v) {
            if (iswdigit(c)) current += c;
            else if (!current.empty()) { parts.push_back(_wtoi(current.c_str())); current.clear(); }
        }
        if (!current.empty()) parts.push_back(_wtoi(current.c_str()));
        while (parts.size() < 3) parts.push_back(0);
        return parts;
    };
    auto pa = parse(a), pb = parse(b);
    for (size_t i = 0; i < 3; ++i) {
        if (pa[i] != pb[i]) return pa[i] > pb[i] ? 1 : -1;
    }
    return 0;
}

void CheckForUpdate(HWND hwnd) {
    SetWindowTextW(g_detail, L"正在检查更新……");
    std::string versionText;
    if (!HttpDownload(L"https://raw.githubusercontent.com/rql888/windows-cleaner-tool/main/version.txt", versionText)) {
        MessageBoxW(hwnd, L"检查更新失败，可能是网络不通。\r\n稍后再点一次“更新”试试。", L"检查更新", MB_OK | MB_ICONWARNING);
        return;
    }
    std::wstring latest = Utf8ToWide(versionText);
    latest.erase(std::remove_if(latest.begin(), latest.end(), [](wchar_t c){ return c == L' ' || c == L'\r' || c == L'\n' || c == L'\t'; }), latest.end());
    if (!latest.empty() && (latest[0] == L'v' || latest[0] == L'V')) latest = latest.substr(1);
    if (latest.empty() || CompareVersions(latest, APP_VERSION) <= 0) {
        std::wstring text = std::wstring(L"已经是最新版本 v") + APP_VERSION + L"，不用更新。";
        MessageBoxW(hwnd, text.c_str(), L"检查更新", MB_OK | MB_ICONINFORMATION);
        SetWindowTextW(g_detail, text.c_str());
        return;
    }
    std::wstring text = L"发现新版本 v" + latest + L"（当前 v" + APP_VERSION + L"）。\r\n现在自动下载并更新吗？更新后工具会自动重新打开。";
    if (MessageBoxW(hwnd, text.c_str(), L"有新版本", MB_YESNO | MB_ICONINFORMATION) != IDYES) return;
    SetWindowTextW(g_detail, L"正在下载新版……");
    std::string encoded;
    if (!HttpDownload(L"https://raw.githubusercontent.com/rql888/windows-cleaner-tool/main/release/WindowsCleaner.exe.b64", encoded) || encoded.size() < 100000) {
        MessageBoxW(hwnd, L"下载新版失败，请检查网络后重试。", L"更新失败", MB_OK | MB_ICONERROR);
        return;
    }
    DWORD decodedSize = 0;
    if (!CryptStringToBinaryA(encoded.c_str(), (DWORD)encoded.size(), CRYPT_STRING_BASE64, nullptr, &decodedSize, nullptr, nullptr) || decodedSize < 100000) {
        MessageBoxW(hwnd, L"新版文件不完整，更新已取消。", L"更新失败", MB_OK | MB_ICONERROR);
        return;
    }
    std::string data(decodedSize, '\0');
    if (!CryptStringToBinaryA(encoded.c_str(), (DWORD)encoded.size(), CRYPT_STRING_BASE64, reinterpret_cast<BYTE*>(&data[0]), &decodedSize, nullptr, nullptr) ||
        data[0] != 'M' || data[1] != 'Z') {
        MessageBoxW(hwnd, L"新版文件不完整，更新已取消。", L"更新失败", MB_OK | MB_ICONERROR);
        return;
    }
    data.resize(decodedSize);
    wchar_t tempDir[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tempDir);
    std::wstring newExe = std::wstring(tempDir) + L"WindowsCleaner_new.exe";
    HANDLE file = CreateFileW(newExe.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        MessageBoxW(hwnd, L"保存新版失败。", L"更新失败", MB_OK | MB_ICONERROR);
        return;
    }
    DWORD written = 0;
    WriteFile(file, data.data(), (DWORD)data.size(), &written, nullptr);
    CloseHandle(file);
    wchar_t currentExe[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, currentExe, MAX_PATH);
    std::wstring batchPath = std::wstring(tempDir) + L"WindowsCleaner_update.bat";
    std::wstring batch = L"@echo off\r\ntimeout /t 2 /nobreak >nul\r\ncopy /y \"" + newExe + L"\" \"" + currentExe + L"\" >nul\r\nstart \"\" \"" + currentExe + L"\"\r\ndel \"" + batchPath + L"\"\r\n";
    HANDLE batchFile = CreateFileW(batchPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (batchFile == INVALID_HANDLE_VALUE) {
        MessageBoxW(hwnd, L"准备更新失败。", L"更新失败", MB_OK | MB_ICONERROR);
        return;
    }
    int batchLen = WideCharToMultiByte(CP_ACP, 0, batch.c_str(), (int)batch.size(), nullptr, 0, nullptr, nullptr);
    std::string batchAnsi(batchLen, '\0');
    WideCharToMultiByte(CP_ACP, 0, batch.c_str(), (int)batch.size(), &batchAnsi[0], batchLen, nullptr, nullptr);
    WriteFile(batchFile, batchAnsi.data(), (DWORD)batchAnsi.size(), &written, nullptr);
    CloseHandle(batchFile);
    MessageBoxW(hwnd, L"新版下载完成。工具将关闭并自动重新打开，打开后就是新版。", L"更新完成", MB_OK | MB_ICONINFORMATION);
    ShellExecuteW(hwnd, L"open", batchPath.c_str(), nullptr, nullptr, SW_HIDE);
    PostQuitMessage(0);
}


struct ResidueItem {
    std::wstring kind;
    std::wstring path;
    HKEY hive = nullptr;
    std::wstring regPath;
    std::wstring valueName;
};

bool PathExists(const std::wstring& path) {
    return !path.empty() && GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

bool RecyclePath(const std::wstring& path) {
    std::wstring from = path;
    from.push_back(L'\0');
    from.push_back(L'\0');
    SHFILEOPSTRUCTW op = {};
    op.wFunc = FO_DELETE;
    op.pFrom = from.c_str();
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT;
    return SHFileOperationW(&op) == 0 && !op.fAnyOperationsAborted;
}

void ScanResidueRegistry(HKEY hive, const wchar_t* path, const App& app, std::vector<ResidueItem>& items) {
    HKEY root = nullptr;
    if (RegOpenKeyExW(hive, path, 0, KEY_READ, &root) != ERROR_SUCCESS) return;
    std::wstring appName = Lower(app.name);
    DWORD index = 0;
    wchar_t subName[512];
    while (true) {
        DWORD len = 512;
        if (RegEnumKeyExW(root, index++, subName, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        HKEY sub = nullptr;
        if (RegOpenKeyExW(root, subName, 0, KEY_READ, &sub) != ERROR_SUCCESS) continue;
        std::wstring display = RegString(sub, L"DisplayName");
        std::wstring location = RegString(sub, L"InstallLocation");
        bool match = !display.empty() && (Lower(display) == appName || Lower(display).find(appName) != std::wstring::npos);
        if (!match && !app.location.empty() && !location.empty() && Lower(location) == Lower(app.location)) match = true;
        if (match) {
            ResidueItem item;
            item.kind = L"注册表";
            item.path = display.empty() ? subName : display;
            item.hive = hive;
            item.regPath = std::wstring(path) + L"\\" + subName;
            items.push_back(item);
        }
        RegCloseKey(sub);
    }
    RegCloseKey(root);
}

void ScanResidueRunKey(HKEY hive, const App& app, std::vector<ResidueItem>& items) {
    const wchar_t* path = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run";
    HKEY key = nullptr;
    if (RegOpenKeyExW(hive, path, 0, KEY_READ, &key) != ERROR_SUCCESS) return;
    DWORD index = 0;
    while (true) {
        wchar_t name[512];
        DWORD nameLen = 512;
        wchar_t value[4096];
        DWORD valueLen = sizeof(value);
        DWORD type = 0;
        LONG r = RegEnumValueW(key, index++, name, &nameLen, nullptr, &type, reinterpret_cast<LPBYTE>(value), &valueLen);
        if (r != ERROR_SUCCESS) break;
        if (type != REG_SZ && type != REG_EXPAND_SZ) continue;
        value[4095] = L'\0';
        std::wstring text = Lower(std::wstring(name) + L" " + value);
        bool match = text.find(Lower(app.name)) != std::wstring::npos;
        if (!match && !app.location.empty() && text.find(Lower(app.location)) != std::wstring::npos) match = true;
        if (match) {
            ResidueItem item;
            item.kind = L"启动项";
            item.path = name;
            item.hive = hive;
            item.regPath = path;
            item.valueName = name;
            items.push_back(item);
        }
    }
    RegCloseKey(key);
}

std::vector<ResidueItem> ScanResidue(const App& app) {
    std::vector<ResidueItem> items;
    const wchar_t* uninstallPaths[] = {
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall"
    };
    for (auto path : uninstallPaths) {
        ScanResidueRegistry(HKEY_LOCAL_MACHINE, path, app, items);
        ScanResidueRegistry(HKEY_CURRENT_USER, path, app, items);
    }
    ScanResidueRunKey(HKEY_LOCAL_MACHINE, app, items);
    ScanResidueRunKey(HKEY_CURRENT_USER, app, items);
    std::vector<std::wstring> folders;
    if (!app.location.empty()) folders.push_back(app.location);
    std::wstring local = Env(L"LOCALAPPDATA");
    std::wstring roaming = Env(L"APPDATA");
    std::wstring programData = Env(L"ProgramData");
    for (auto base : {local, roaming, programData}) {
        if (base.empty()) continue;
        if (!app.name.empty()) folders.push_back(base + L"\\" + app.name);
        if (!app.publisher.empty() && Lower(app.publisher) != L"microsoft") folders.push_back(base + L"\\" + app.publisher + L"\\" + app.name);
    }
    std::set<std::wstring> seen;
    for (auto& folder : folders) {
        std::wstring key = Lower(folder);
        if (seen.count(key)) continue;
        seen.insert(key);
        if (PathExists(folder)) {
            ResidueItem item;
            item.kind = L"文件夹";
            item.path = folder;
            items.push_back(item);
        }
    }
    return items;
}

void CleanResidue(HWND hwnd, const App& app) {
    auto items = ScanResidue(app);
    if (items.empty()) {
        MessageBoxW(hwnd, L"没有发现残留，已经删干净了。", L"残留", MB_OK | MB_ICONINFORMATION);
        SetWindowTextW(g_detail, L"残留扫描完成：没有发现残留。");
        return;
    }
    std::wstring text = L"发现 " + std::to_wstring(items.size()) + L" 处残留：\r\n\r\n";
    for (size_t i = 0; i < items.size() && i < 20; ++i) {
        text += L"【" + items[i].kind + L"】" + items[i].path + L"\r\n";
    }
    if (items.size() > 20) text += L"……\r\n";
    text += L"\r\n确定全部删除吗？\r\n文件夹会先移到回收站，注册表和启动项会直接删除。";
    if (MessageBoxW(hwnd, text.c_str(), L"发现残留", MB_YESNO | MB_ICONWARNING) != IDYES) return;
    int ok = 0, fail = 0;
    for (auto& item : items) {
        bool done = false;
        if (item.kind == L"文件夹") {
            done = RecyclePath(item.path);
        } else if (item.kind == L"启动项") {
            HKEY key = nullptr;
            if (RegOpenKeyExW(item.hive, item.regPath.c_str(), 0, KEY_SET_VALUE, &key) == ERROR_SUCCESS) {
                done = RegDeleteValueW(key, item.valueName.c_str()) == ERROR_SUCCESS;
                RegCloseKey(key);
            }
        } else {
            done = RegDeleteTreeW(item.hive, item.regPath.c_str()) == ERROR_SUCCESS;
        }
        if (done) ++ok; else ++fail;
    }
    ScanApps();
    std::wstring result = L"残留清理完成：成功 " + std::to_wstring(ok) + L" 处";
    if (fail > 0) result += L"，失败 " + std::to_wstring(fail) + L" 处。失败的可能是权限不够，右键本工具以管理员身份运行后再点“残留”";
    result += L"。";
    MessageBoxW(hwnd, result.c_str(), L"残留", MB_OK | (fail ? MB_ICONWARNING : MB_ICONINFORMATION));
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
    case WM_CREATE: {
        HFONT font = CreateFontW(-18, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Microsoft YaHei UI");
        std::wstring titleText = std::wstring(L"软件清理工具  v") + APP_VERSION;
        HWND title = CreateWindowExW(0, L"STATIC", titleText.c_str(),
            WS_CHILD | WS_VISIBLE, 16, 10, 620, 30, hwnd, nullptr, GetModuleHandleW(nullptr), nullptr);
        SendMessageW(title, WM_SETFONT, (WPARAM)font, TRUE);
        MakeButton(hwnd, L"还原", 1140, 8, 80, ID_RESTORE_POINT);
        MakeButton(hwnd, L"更新", 1230, 8, 80, ID_CHECK_UPDATE);

        HWND note = CreateWindowExW(0, L"STATIC", L"黄色谨慎，绿色可卸载，紫色残留。卸载后自动刷新。",
            WS_CHILD | WS_VISIBLE, 16, 42, 1180, 24, hwnd, nullptr, GetModuleHandleW(nullptr), nullptr);
        SendMessageW(note, WM_SETFONT, (WPARAM)font, TRUE);

        g_search = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
            16, 72, 220, 36, hwnd, (HMENU)(INT_PTR)ID_SEARCH, GetModuleHandleW(nullptr), nullptr);
        SendMessageW(g_search, EM_SETCUEBANNER, TRUE, (LPARAM)L"搜索");
        SendMessageW(g_search, WM_SETFONT, (WPARAM)font, TRUE);

        HWND refreshBtn = CreateWindowExW(0, L"BUTTON", L"刷新", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            246, 68, 90, 42, hwnd, (HMENU)(INT_PTR)ID_REFRESH, GetModuleHandleW(nullptr), nullptr);
        SendMessageW(refreshBtn, WM_SETFONT, (WPARAM)font, TRUE);

        g_hideDoNotDelete = CreateWindowExW(0, L"BUTTON", L"隐藏", WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
            346, 72, 80, 34, hwnd, (HMENU)(INT_PTR)ID_HIDE_DO_NOT_DELETE, GetModuleHandleW(nullptr), nullptr);
        SendMessageW(g_hideDoNotDelete, BM_SETCHECK, BST_CHECKED, 0);
        SendMessageW(g_hideDoNotDelete, WM_SETFONT, (WPARAM)font, TRUE);

        MakeButton(hwnd, L"卸载", 436, 72, 90, ID_UNINSTALL);
        MakeButton(hwnd, L"位置", 536, 72, 90, ID_OPEN_FOLDER);
        MakeButton(hwnd, L"清理", 636, 72, 90, ID_CLEAN_TEMP);
        MakeButton(hwnd, L"回收", 736, 72, 90, ID_EMPTY_RECYCLE);
        MakeButton(hwnd, L"扫描", 836, 72, 90, ID_SCAN_PORTABLE);
        MakeButton(hwnd, L"残留", 936, 72, 90, ID_RESIDUE);

        g_list = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"",
            WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
            16, 118, 1322, 560, hwnd, (HMENU)(INT_PTR)ID_LIST, GetModuleHandleW(nullptr), nullptr);
        ListView_SetExtendedListViewStyle(g_list, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
        SendMessageW(g_list, WM_SETFONT, (WPARAM)font, TRUE);

        const wchar_t* cols[] = {L"建议", L"软件", L"盘符", L"大小", L"版本", L"发布者", L"位置"};
        int widths[] = {110, 330, 70, 110, 130, 220, 340};
        for (int i = 0; i < 7; ++i) {
            LVCOLUMNW col = {};
            col.mask = LVCF_TEXT | LVCF_WIDTH;
            col.pszText = const_cast<LPWSTR>(cols[i]);
            col.cx = widths[i];
            ListView_InsertColumn(g_list, i, &col);
        }

        g_detail = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"正在扫描软件……",
            WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_READONLY | WS_VSCROLL,
            16, 690, 1322, 70, hwnd, nullptr, GetModuleHandleW(nullptr), nullptr);
        SendMessageW(g_detail, WM_SETFONT, (WPARAM)font, TRUE);

        ScanApps();
        return 0;
    }
    case WM_UNINSTALL_DONE: {
        ScanApps();
        if (wParam) {
            MessageBoxW(hwnd, L"卸载完成，列表已经自动刷新。\r\n接下来自动扫描注册表和文件夹残留。", L"完成", MB_OK | MB_ICONINFORMATION);
            if (g_hasLastUninstalled) CleanResidue(hwnd, g_lastUninstalled);
        }
        else MessageBoxW(hwnd, L"打开卸载程序失败，列表已经自动刷新。\r\n请右键本工具，选择以管理员身份运行后再试。", L"失败", MB_OK | MB_ICONERROR);
        return 0;
    }
    case WM_SIZE: {
        int w = LOWORD(lParam), h = HIWORD(lParam);
        if (g_list) MoveWindow(g_list, 16, 118, w - 32, h - 200, TRUE);
        if (g_detail) MoveWindow(g_detail, 16, h - 82, w - 32, 66, TRUE);
        return 0;
    }
    case WM_COMMAND: {
        int id = LOWORD(wParam);
        int code = HIWORD(wParam);
        if (id == ID_SEARCH && code == EN_CHANGE) {
            RefreshList();
            return 0;
        }
        if (id == ID_REFRESH) {
            ScanApps();
            return 0;
        }
        if (id == ID_HIDE_DO_NOT_DELETE) {
            RefreshList();
            return 0;
        }
        if (id == ID_CHECK_UPDATE) {
            CheckForUpdate(hwnd);
            return 0;
        }
        if (id == ID_UNINSTALL) {
            App* app = SelectedApp();
            if (!app) { MessageBoxW(hwnd, L"请先选中一个软件。", L"提示", MB_OK | MB_ICONINFORMATION); return 0; }
            if (app->portable) {
                MessageBoxW(hwnd, L"这是便携软件，没有官方卸载程序。\r\n确认不用后，建议先把整个软件文件夹移到回收站，观察几天没问题再清空。", L"便携软件", MB_OK | MB_ICONINFORMATION);
                return 0;
            }
            if (app->risk == L"不要删") {
                MessageBoxW(hwnd, (L"这个软件被标记为“不要删”。\r\n" + app->reason + L"\r\n为了避免系统或软件出问题，本工具不会卸载它。").c_str(), L"已阻止", MB_OK | MB_ICONWARNING);
                return 0;
            }
            if (app->uninstall.empty()) {
                MessageBoxW(hwnd, L"这个软件没有官方卸载命令，可能是残留记录。本工具不会直接删文件。", L"无法卸载", MB_OK | MB_ICONWARNING);
                return 0;
            }
            std::wstring text = L"确定要卸载“" + app->name + L"”吗？\r\n\r\n建议等级：" + app->risk + L"\r\n" + app->reason + L"\r\n\r\n接下来会打开软件自带的官方卸载程序。";
            if (MessageBoxW(hwnd, text.c_str(), L"确认卸载", MB_YESNO | MB_ICONWARNING) != IDYES) return 0;
            if (app->risk == L"谨慎" && MessageBoxW(hwnd, L"这是“谨慎”类软件。再次确认：你确定以后不用它了吗？", L"再次确认", MB_YESNO | MB_ICONWARNING) != IDYES) return 0;
            g_lastUninstalled = *app;
            g_hasLastUninstalled = true;
            UninstallJob* job = new UninstallJob{hwnd, app->uninstall};
            HANDLE thread = CreateThread(nullptr, 0, UninstallThread, job, 0, nullptr);
            if (!thread) {
                delete job;
                MessageBoxW(hwnd, L"打开卸载程序失败。请右键本工具，选择以管理员身份运行后再试。", L"失败", MB_OK | MB_ICONERROR);
            } else {
                CloseHandle(thread);
                SetWindowTextW(g_detail, L"官方卸载程序已打开。请按卸载窗口的提示操作，完成后这里会自动刷新列表。");
            }
            return 0;
        }
        if (id == ID_OPEN_FOLDER) {
            App* app = SelectedApp();
            if (!app) { MessageBoxW(hwnd, L"请先选中一个软件。", L"提示", MB_OK | MB_ICONINFORMATION); return 0; }
            if (app->location.empty()) { MessageBoxW(hwnd, L"这个软件没有记录安装位置。", L"打不开", MB_OK | MB_ICONINFORMATION); return 0; }
            if (app->portable) {
                std::wstring args = L"/select,\"" + app->location + L"\"";
                ShellExecuteW(hwnd, L"open", L"explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
            } else {
                ShellExecuteW(hwnd, L"open", app->location.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            }
            return 0;
        }
        if (id == ID_RESIDUE) {
            App* app = SelectedApp();
            if (app) CleanResidue(hwnd, *app);
            else if (g_hasLastUninstalled) CleanResidue(hwnd, g_lastUninstalled);
            else MessageBoxW(hwnd, L"请先选中一个软件，或先卸载一个软件。", L"残留", MB_OK | MB_ICONINFORMATION);
            return 0;
        }
        if (id == ID_CLEAN_TEMP) {
            if (MessageBoxW(hwnd, L"确定清理临时文件和缩略图缓存吗？\r\n正在使用的文件会自动跳过。", L"确认清理", MB_YESNO | MB_ICONWARNING) != IDYES) return 0;
            DeleteFolderContents(Env(L"TEMP"));
            std::wstring systemRoot = Env(L"SystemRoot");
            if (!systemRoot.empty()) DeleteFolderContents(systemRoot + L"\\Temp");
            std::wstring local = Env(L"LOCALAPPDATA");
            if (!local.empty()) {
                std::wstring explorer = local + L"\\Microsoft\\Windows\\Explorer";
                WIN32_FIND_DATAW data;
                HANDLE h = FindFirstFileW((explorer + L"\\thumbcache_*").c_str(), &data);
                if (h != INVALID_HANDLE_VALUE) {
                    do { DeleteFileW((explorer + L"\\" + data.cFileName).c_str()); } while (FindNextFileW(h, &data));
                    FindClose(h);
                }
            }
            MessageBoxW(hwnd, L"临时文件清理完成。", L"完成", MB_OK | MB_ICONINFORMATION);
            return 0;
        }
        if (id == ID_EMPTY_RECYCLE) {
            if (MessageBoxW(hwnd, L"确定清空回收站吗？清空后里面的文件很难恢复。", L"确认", MB_YESNO | MB_ICONWARNING) != IDYES) return 0;
            SHEmptyRecycleBinW(hwnd, nullptr, SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND);
            MessageBoxW(hwnd, L"回收站已清空。", L"完成", MB_OK | MB_ICONINFORMATION);
            return 0;
        }
        if (id == ID_SCAN_PORTABLE) {
            BROWSEINFOW bi = {};
            bi.hwndOwner = hwnd;
            bi.lpszTitle = L"选择要扫描的文件夹。建议选 D 盘或 E 盘的软件文件夹，不要一开始就扫整个系统盘。";
            bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
            LPITEMIDLIST pidl = SHBrowseForFolderW(&bi);
            if (!pidl) return 0;
            wchar_t path[MAX_PATH] = {};
            SHGetPathFromIDListW(pidl, path);
            CoTaskMemFree(pidl);
            g_portableMode = true;
            g_apps.clear();
            ScanPortableFolder(path, 0);
            RefreshList();
            std::wstring msg = L"扫描完成，找到 " + std::to_wstring(g_apps.size()) + L" 个便携程序。点“位置”可以定位文件。";
            SetWindowTextW(g_detail, msg.c_str());
            return 0;
        }
        if (id == ID_RESTORE_POINT) {
            HINSTANCE result = ShellExecuteW(hwnd, L"runas", L"powershell.exe",
                L"-NoProfile -ExecutionPolicy Bypass -Command \"Enable-ComputerRestore -Drive $env:SystemDrive -ErrorAction SilentlyContinue; Checkpoint-Computer -Description 'WindowsCleaner 手动还原点' -RestorePointType 'MODIFY_SETTINGS'; Write-Host '还原点创建完成，按任意键关闭'; pause\"",
                nullptr, SW_SHOWNORMAL);
            if ((INT_PTR)result <= 32) MessageBoxW(hwnd, L"无法启动还原点创建。请确认系统还原已开启。", L"失败", MB_OK | MB_ICONERROR);
            return 0;
        }
        break;
    }
    case WM_NOTIFY: {
        LPNMHDR hdr = reinterpret_cast<LPNMHDR>(lParam);
        if (hdr->idFrom == ID_LIST && hdr->code == LVN_ITEMCHANGED) {
            App* app = SelectedApp();
            if (app) {
                std::wstring text = L"建议：" + app->risk + L"\r\n原因：" + app->reason + L"\r\n位置：" + app->location;
                SetWindowTextW(g_detail, text.c_str());
            }
            return 0;
        }
        if (hdr->idFrom == ID_LIST && hdr->code == NM_CUSTOMDRAW) {
            LPNMLVCUSTOMDRAW draw = reinterpret_cast<LPNMLVCUSTOMDRAW>(lParam);
            if (draw->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
            if (draw->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) {
                int index = (int)draw->nmcd.dwItemSpec;
                if (index >= 0 && index < (int)g_filtered.size()) {
                    std::wstring risk = g_filtered[index].risk;
                    if (risk == L"不要删") draw->clrTextBk = RGB(255, 220, 220);
                    else if (risk == L"谨慎") draw->clrTextBk = RGB(255, 243, 205);
                    else if (risk == L"一般可卸载") draw->clrTextBk = RGB(220, 245, 220);
                    else if (risk == L"疑似残留") draw->clrTextBk = RGB(230, 230, 250);
                    else if (risk == L"便携软件") draw->clrTextBk = RGB(220, 240, 255);
                }
                return CDRF_NEWFONT;
            }
        }
        break;
    }
    case WM_CONTEXTMENU: {
        if ((HWND)wParam == g_list) {
            POINT pt = {GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)};
            if (pt.x == -1 && pt.y == -1) {
                RECT rc;
                GetWindowRect(g_list, &rc);
                pt.x = rc.left + 40;
                pt.y = rc.top + 40;
            } else {
                POINT clientPt = pt;
                ScreenToClient(g_list, &clientPt);
                LVHITTESTINFO hit = {};
                hit.pt = clientPt;
                int index = ListView_HitTest(g_list, &hit);
                if (index >= 0) {
                    ListView_SetItemState(g_list, index, LVIS_SELECTED | LVIS_FOCUSED, LVIS_SELECTED | LVIS_FOCUSED);
                }
            }
            HMENU menu = CreatePopupMenu();
            AppendMenuW(menu, MF_STRING, ID_UNINSTALL, L"卸载");
            AppendMenuW(menu, MF_STRING, ID_OPEN_FOLDER, L"位置");
            TrackPopupMenu(menu, TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, nullptr);
            DestroyMenu(menu);
            return 0;
        }
        break;
    }
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int nCmdShow) {
    INITCOMMONCONTROLSEX icc = {sizeof(icc), ICC_LISTVIEW_CLASSES};
    InitCommonControlsEx(&icc);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    WNDCLASSW wc = {};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"WindowsCleanerWindow";
    RegisterClassW(&wc);

    g_hwnd = CreateWindowExW(0, wc.lpszClassName, L"软件清理工具",
        WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 1370, 820,
        nullptr, nullptr, hInstance, nullptr);
    ShowWindow(g_hwnd, nCmdShow);
    UpdateWindow(g_hwnd);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    CoUninitialize();
    return (int)msg.wParam;
}
