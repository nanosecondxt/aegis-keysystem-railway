#pragma once
#include <windows.h>
#include <ncrypt.h>
#include <nlohmann/json.hpp>
#include <chrono>
#include <filesystem>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <stop_token>
#include <string>

namespace licensing {
using json = nlohmann::json;
class Error : public std::runtime_error {
public:
    int status;
    explicit Error(std::string code, int http=0):std::runtime_error(std::move(code)),status(http){}
};
struct Response { int status; std::string body; };
class Transport {
public:
    virtual ~Transport()=default;
    virtual Response post(const std::string& path,const json& body,const std::string& bearer,std::stop_token stop)=0;
};
class WinHttpTransport final : public Transport {
    std::wstring host_;
    unsigned short port_{};
public:
    explicit WinHttpTransport(const std::wstring& origin);
    Response post(const std::string&,const json&,const std::string&,std::stop_token) override;
};
class DeviceKey {
    NCRYPT_PROV_HANDLE provider_{};
    NCRYPT_KEY_HANDLE key_{};
public:
    explicit DeviceKey(const std::wstring& name,bool tpm=false);
    ~DeviceKey();
    DeviceKey(const DeviceKey&)=delete;
    DeviceKey& operator=(const DeviceKey&)=delete;
    json public_key() const;
    std::string sign(const std::string& message) const;
    // Explicit customer-approved re-enrollment after a server-side reset; call before constructing Client.
    static bool remove_local(const std::wstring& name,bool tpm=false);
};
bool valid_license(const std::string& key);
json parse_response(const Response& response);
void save_refresh(const std::filesystem::path& path,const std::string& refresh);
std::string load_refresh(const std::filesystem::path& path);
class Client {
    std::shared_ptr<Transport> http_;
    DeviceKey device_;
    std::timed_mutex mutex_;
    std::string product_, access_, refresh_, session_id_, device_id_;
    std::chrono::steady_clock::time_point expires_{};
    std::unique_lock<std::timed_mutex> lock(std::stop_token stop);
    json call(const std::string& action,const json& payload,const std::string& path,const std::string& bearer,std::stop_token stop);
    void accept(const json& response);
    void renew_locked(std::stop_token stop);
public:
    Client(std::shared_ptr<Transport> transport,std::string product,std::wstring key_name,bool tpm=false);
    ~Client();
    json activate(const std::string& license,std::stop_token stop={});
    json session(const std::string& license,const std::string& device_id,std::stop_token stop={});
    void renew(std::stop_token stop={});
    bool authorize(const std::string& scope,std::stop_token stop={});
    void logout(std::stop_token stop={});
    void restore_refresh(const std::filesystem::path& file,std::stop_token stop={});
    void persist_refresh(const std::filesystem::path& file,std::stop_token stop={});
};
}
