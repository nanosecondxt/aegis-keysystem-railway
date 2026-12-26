#include "licensing.hpp"
#include <winhttp.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <algorithm>
#include <array>
#include <fstream>
#include <regex>
#include <thread>
#include <vector>

namespace licensing {
namespace {
struct Internet {
    HINTERNET value{};
    explicit Internet(HINTERNET h):value(h){if(!h) throw Error("transport_error");}
    ~Internet(){if(value) WinHttpCloseHandle(value);}
    Internet(const Internet&)=delete;
};
void checked(bool ok){if(!ok) throw Error(GetLastError()==ERROR_WINHTTP_TIMEOUT?"timeout":"transport_error");}
void cancelled(std::stop_token stop){if(stop.stop_requested()) throw Error("cancelled");}
void erase(std::string& value){if(!value.empty()) SecureZeroMemory(value.data(),value.size());value.clear();}
std::wstring wide(const std::string& s){
    if(s.size()>32768) throw Error("invalid_input");
    int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),nullptr,0);
    if(n<=0 && !s.empty()) throw Error("invalid_utf8");
    std::wstring out(static_cast<size_t>(n),L'\0');
    if(n) checked(MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,s.data(),static_cast<int>(s.size()),out.data(),n)==n);
    return out;
}
std::vector<unsigned char> digest(const std::string& value){
    BCRYPT_ALG_HANDLE alg{}; BCRYPT_HASH_HANDLE hash{};
    if(BCryptOpenAlgorithmProvider(&alg,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0) throw Error("device_crypto_error");
    std::vector<unsigned char> out(32);
    auto status=BCryptCreateHash(alg,&hash,nullptr,0,nullptr,0,0);
    if(status>=0) status=BCryptHashData(hash,reinterpret_cast<PUCHAR>(const_cast<char*>(value.data())),static_cast<ULONG>(value.size()),0);
    if(status>=0) status=BCryptFinishHash(hash,out.data(),static_cast<ULONG>(out.size()),0);
    if(hash) BCryptDestroyHash(hash); BCryptCloseAlgorithmProvider(alg,0);
    if(status<0) throw Error("device_crypto_error");
    return out;
}
std::string base64(const unsigned char* bytes,size_t size){
    DWORD n=0;
    if(!CryptBinaryToStringA(bytes,static_cast<DWORD>(size),CRYPT_STRING_BASE64|CRYPT_STRING_NOCRLF,nullptr,&n)) throw Error("device_crypto_error");
    std::string out(n,'\0');
    if(!CryptBinaryToStringA(bytes,static_cast<DWORD>(size),CRYPT_STRING_BASE64|CRYPT_STRING_NOCRLF,out.data(),&n)) throw Error("device_crypto_error");
    out.resize(n); while(!out.empty()&&(out.back()=='\0'||out.back()=='='))out.pop_back();
    std::replace(out.begin(),out.end(),'+','-');std::replace(out.begin(),out.end(),'/','_');return out;
}
std::string field(const json& data,const char* name,size_t max=2048){
    if(!data.is_object()||!data.contains(name)||!data.at(name).is_string()) throw Error("malformed_response");
    auto s=data.at(name).get<std::string>();
    if(s.empty()||s.size()>max)throw Error("malformed_response");return s;
}
bool uuid(const std::string& value){return std::regex_match(value,std::regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"));}
void delay(unsigned attempt,std::stop_token stop){
    unsigned int random=0; BCryptGenRandom(nullptr,reinterpret_cast<PUCHAR>(&random),sizeof(random),BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    auto until=std::chrono::steady_clock::now()+std::chrono::milliseconds((200u<<attempt)+(random%200));
    while(std::chrono::steady_clock::now()<until){cancelled(stop);std::this_thread::sleep_for(std::chrono::milliseconds(25));}
}
}

bool valid_license(const std::string& value){return value.size()==32&&std::all_of(value.begin(),value.end(),[](char c){return c>='0'&&c<='9';});}

WinHttpTransport::WinHttpTransport(const std::wstring& origin){
    URL_COMPONENTS url{};url.dwStructSize=sizeof(url);url.dwHostNameLength=static_cast<DWORD>(-1);
    url.dwUrlPathLength=static_cast<DWORD>(-1);url.dwExtraInfoLength=static_cast<DWORD>(-1);
    url.dwUserNameLength=static_cast<DWORD>(-1);url.dwPasswordLength=static_cast<DWORD>(-1);
    if(!WinHttpCrackUrl(origin.c_str(),0,0,&url)||url.nScheme!=INTERNET_SCHEME_HTTPS||
       !url.dwHostNameLength||url.dwUserNameLength||url.dwPasswordLength||url.dwExtraInfoLength||
       (url.dwUrlPathLength && std::wstring(url.lpszUrlPath,url.dwUrlPathLength)!=L"/"))throw Error("https_origin_required");
    host_.assign(url.lpszHostName,url.dwHostNameLength);port_=url.nPort;
}

Response WinHttpTransport::post(const std::string& path,const json& body,const std::string& bearer,std::stop_token stop){
    cancelled(stop);
    if(path.rfind("/api/v1/",0)!=0||path.find_first_of("\r\n?#")!=std::string::npos)throw Error("invalid_path");
    if(bearer.find_first_of("\r\n")!=std::string::npos||bearer.size()>2048)throw Error("invalid_token");
    auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(30);
    // Windows trust store, certificate chain and hostname verification stay enabled.
    Internet session(WinHttpOpen(L"LicensingClient/1.0",WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0));
    checked(WinHttpSetTimeouts(session.value,5000,5000,5000,5000));
    DWORD protocols=WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
    checked(WinHttpSetOption(session.value,WINHTTP_OPTION_SECURE_PROTOCOLS,&protocols,sizeof(protocols)));
    Internet connection(WinHttpConnect(session.value,host_.c_str(),port_,0));
    auto wpath=wide(path);
    Internet request(WinHttpOpenRequest(connection.value,L"POST",wpath.c_str(),nullptr,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,WINHTTP_FLAG_SECURE));
    DWORD redirects=WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    checked(WinHttpSetOption(request.value,WINHTTP_OPTION_REDIRECT_POLICY,&redirects,sizeof(redirects)));
    std::wstring headers=L"Content-Type: application/json\r\nAccept: application/json\r\n";
    if(!bearer.empty())headers+=L"Authorization: Bearer "+wide(bearer)+L"\r\n";
    std::string payload=body.dump();
    if(payload.size()>32768)throw Error("request_too_large");
    cancelled(stop);
    checked(WinHttpSendRequest(request.value,headers.c_str(),static_cast<DWORD>(-1),payload.data(),static_cast<DWORD>(payload.size()),static_cast<DWORD>(payload.size()),0));
    erase(payload);cancelled(stop);
    checked(WinHttpReceiveResponse(request.value,nullptr));
    DWORD status=0,n=sizeof(status);
    checked(WinHttpQueryHeaders(request.value,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,WINHTTP_HEADER_NAME_BY_INDEX,&status,&n,WINHTTP_NO_HEADER_INDEX));
    Response result{static_cast<int>(status),{}};
    std::array<char,4096> buffer{};
    for(;;){
        cancelled(stop);if(std::chrono::steady_clock::now()>deadline)throw Error("timeout");
        DWORD got=0;checked(WinHttpReadData(request.value,buffer.data(),static_cast<DWORD>(buffer.size()),&got));
        if(!got)break;
        if(result.body.size()+got>32768)throw Error("response_too_large");
        result.body.append(buffer.data(),got);
    }
    cancelled(stop);return result;
}

DeviceKey::DeviceKey(const std::wstring& name,bool tpm){
    if(name.empty()||name.size()>200)throw Error("invalid_key_name");
    if(NCryptOpenStorageProvider(&provider_,tpm?MS_PLATFORM_CRYPTO_PROVIDER:MS_KEY_STORAGE_PROVIDER,0)!=ERROR_SUCCESS)throw Error("device_key_unavailable");
    auto status=NCryptOpenKey(provider_,&key_,name.c_str(),0,0);
    if(status==NTE_BAD_KEYSET){
        status=NCryptCreatePersistedKey(provider_,&key_,NCRYPT_ECDSA_P256_ALGORITHM,name.c_str(),0,0);
        DWORD policy=0;
        if(status==ERROR_SUCCESS)status=NCryptSetProperty(key_,NCRYPT_EXPORT_POLICY_PROPERTY,reinterpret_cast<PBYTE>(&policy),sizeof(policy),0);
        if(status==ERROR_SUCCESS)status=NCryptFinalizeKey(key_,0);
        // Another process may have created the same named key. Reopen it without overwrite.
        if(status==NTE_EXISTS){if(key_)NCryptFreeObject(key_);key_=0;status=NCryptOpenKey(provider_,&key_,name.c_str(),0,0);}
    }
    if(status!=ERROR_SUCCESS){if(key_)NCryptFreeObject(key_);NCryptFreeObject(provider_);provider_=0;key_=0;throw Error("device_key_unavailable");}
}
DeviceKey::~DeviceKey(){if(key_)NCryptFreeObject(key_);if(provider_)NCryptFreeObject(provider_);}
bool DeviceKey::remove_local(const std::wstring& name,bool tpm){
    if(name.empty()||name.size()>200)throw Error("invalid_key_name");
    NCRYPT_PROV_HANDLE provider=0;NCRYPT_KEY_HANDLE key=0;
    if(NCryptOpenStorageProvider(&provider,tpm?MS_PLATFORM_CRYPTO_PROVIDER:MS_KEY_STORAGE_PROVIDER,0)!=ERROR_SUCCESS)throw Error("device_key_unavailable");
    auto status=NCryptOpenKey(provider,&key,name.c_str(),0,0);
    if(status==NTE_BAD_KEYSET){NCryptFreeObject(provider);return false;}
    if(status==ERROR_SUCCESS){status=NCryptDeleteKey(key,0);if(status==ERROR_SUCCESS)key=0;}
    if(key)NCryptFreeObject(key);NCryptFreeObject(provider);
    if(status!=ERROR_SUCCESS)throw Error("device_key_unavailable");return true;
}
json DeviceKey::public_key()const{
    DWORD n=0;
    if(NCryptExportKey(key_,0,BCRYPT_ECCPUBLIC_BLOB,nullptr,nullptr,0,&n,0)!=ERROR_SUCCESS)throw Error("device_crypto_error");
    std::vector<unsigned char> blob(n);
    if(NCryptExportKey(key_,0,BCRYPT_ECCPUBLIC_BLOB,nullptr,blob.data(),n,&n,0)!=ERROR_SUCCESS||n!=sizeof(BCRYPT_ECCKEY_BLOB)+64)throw Error("device_crypto_error");
    BCRYPT_ECCKEY_BLOB header{};memcpy(&header,blob.data(),sizeof(header));
    if(header.dwMagic!=BCRYPT_ECDSA_PUBLIC_P256_MAGIC||header.cbKey!=32)throw Error("device_crypto_error");
    auto xy=blob.data()+sizeof(header);
    return {{"kty","EC"},{"crv","P-256"},{"x",base64(xy,32)},{"y",base64(xy+32,32)}};
}
std::string DeviceKey::sign(const std::string& message)const{
    auto hash=digest(message);DWORD n=0;
    if(NCryptSignHash(key_,nullptr,hash.data(),static_cast<DWORD>(hash.size()),nullptr,0,&n,0)!=ERROR_SUCCESS||n!=64)throw Error("device_crypto_error");
    std::vector<unsigned char> signature(n);
    if(NCryptSignHash(key_,nullptr,hash.data(),static_cast<DWORD>(hash.size()),signature.data(),n,&n,0)!=ERROR_SUCCESS||n!=64)throw Error("device_crypto_error");
    return base64(signature.data(),signature.size());
}

json parse_response(const Response& response){
    if(response.body.size()>32768)throw Error("response_too_large");
    // Bound nesting before parsing; strings and escaped quotes do not affect depth.
    size_t depth=0;bool in_string=false,escape=false;
    for(char c:response.body){
        if(in_string){if(escape)escape=false;else if(c=='\\')escape=true;else if(c=='"')in_string=false;}
        else if(c=='"')in_string=true;
        else if(c=='{'||c=='['){if(++depth>16)throw Error("malformed_response");}
        else if(c=='}'||c==']'){if(depth==0)throw Error("malformed_response");--depth;}
    }
    auto data=json::parse(response.body,nullptr,false);
    if(data.is_discarded()||!data.is_object())throw Error("malformed_response",response.status);
    if(response.status<200||response.status>=300){
        std::string code="service_unavailable";
        if(data.contains("error")&&data["error"].is_object()&&data["error"].contains("code")&&data["error"]["code"].is_string()){
            auto candidate=data["error"]["code"].get<std::string>();
            if(std::regex_match(candidate,std::regex("[a-z_]{1,64}")))code=candidate;
        }
        throw Error(code,response.status);
    }
    return data;
}

void save_refresh(const std::filesystem::path& path,const std::string& refresh){
    if(refresh.size()!=43)throw Error("invalid_refresh_token");
    DATA_BLOB input{static_cast<DWORD>(refresh.size()),reinterpret_cast<BYTE*>(const_cast<char*>(refresh.data()))},out{};
    if(!CryptProtectData(&input,L"Licensing refresh",nullptr,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&out))throw Error("secure_storage_error");
    auto temp=path;temp+=L".new";
    std::ofstream file(temp,std::ios::binary|std::ios::trunc);
    file.write(reinterpret_cast<char*>(out.pbData),out.cbData);file.flush();bool good=file.good();file.close();
    SecureZeroMemory(out.pbData,out.cbData);LocalFree(out.pbData);
    if(!good||!MoveFileExW(temp.c_str(),path.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH))throw Error("secure_storage_error");
}
std::string load_refresh(const std::filesystem::path& path){
    std::error_code ec;auto size=std::filesystem::file_size(path,ec);
    if(ec||size==0||size>16384)throw Error("secure_storage_error");
    std::vector<char> bytes(static_cast<size_t>(size));std::ifstream file(path,std::ios::binary);file.read(bytes.data(),static_cast<std::streamsize>(size));
    if(!file)throw Error("secure_storage_error");
    DATA_BLOB input{static_cast<DWORD>(size),reinterpret_cast<BYTE*>(bytes.data())},out{};
    if(!CryptUnprotectData(&input,nullptr,nullptr,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&out))throw Error("secure_storage_error");
    std::string result(reinterpret_cast<char*>(out.pbData),out.cbData);SecureZeroMemory(out.pbData,out.cbData);LocalFree(out.pbData);
    if(result.size()!=43){erase(result);throw Error("secure_storage_error");}return result;
}

Client::Client(std::shared_ptr<Transport> transport,std::string product,std::wstring name,bool tpm):http_(std::move(transport)),device_(name,tpm),product_(std::move(product)){
    if(!http_||!std::regex_match(product_,std::regex("[a-z0-9_-]{1,48}")))throw Error("invalid_input");
}
Client::~Client(){erase(access_);erase(refresh_);}
std::unique_lock<std::timed_mutex> Client::lock(std::stop_token stop){
    std::unique_lock<std::timed_mutex> hold(mutex_,std::defer_lock);
    while(!hold.try_lock_for(std::chrono::milliseconds(50)))cancelled(stop);
    cancelled(stop);return hold;
}
json Client::call(const std::string& action,const json& payload,const std::string& path,const std::string& bearer,std::stop_token stop){
    json challenge;
    for(unsigned attempt=0;;++attempt){
        cancelled(stop);
        try{challenge=parse_response(http_->post("/api/v1/challenges",{{"action",action},{"payload",payload}},bearer,stop));break;}
        catch(const Error& e){
            const std::string code=e.what();
            const bool transient=code=="timeout"||code=="transport_error"||e.status==502||e.status==503||e.status==504;
            if(attempt>=2||stop.stop_requested()||!transient)throw;
            delay(attempt,stop);
        }
    }
    auto id=field(challenge,"challenge_id",36);auto message=field(challenge,"message",512);
    if(!uuid(id)||message.rfind("licensing-v1\n"+id+"\n",0)!=0)throw Error("malformed_response");
    // Bind the challenge to this exact payload, preventing signing arbitrary server-provided text.
    auto hash=digest(payload.dump());static constexpr char hex[]="0123456789abcdef";std::string expected;
    for(auto byte:hash){expected+=hex[byte>>4];expected+=hex[byte&15];}
    auto suffix="\n"+action+"\n"+expected;
    if(message.size()<suffix.size()||message.substr(message.size()-suffix.size())!=suffix)throw Error("malformed_response");
    json proof={{"payload",payload},{"challenge_id",id},{"signature",device_.sign(message)}};
    // Never retry a mutation after an ambiguous response, especially refresh rotation.
    return parse_response(http_->post(path,proof,bearer,stop));
}
void Client::accept(const json& data){
    auto access=field(data,"access_token"),refresh=field(data,"refresh_token",43),sid=field(data,"session_id",36),did=field(data,"device_id",36);
    if(refresh.size()!=43||!uuid(sid)||!uuid(did)||field(data,"product",48)!=product_||field(data,"token_type",10)!="Bearer"||
       !data.contains("expires_in")||!data["expires_in"].is_number_integer())throw Error("malformed_response");
    auto seconds=data["expires_in"].get<long long>();if(seconds<0||seconds>120)throw Error("malformed_response");
    erase(access_);erase(refresh_);access_=std::move(access);refresh_=std::move(refresh);session_id_=std::move(sid);device_id_=std::move(did);
    expires_=std::chrono::steady_clock::now()+std::chrono::seconds(seconds);
}
json Client::activate(const std::string& license,std::stop_token stop){
    auto hold=lock(stop);if(!valid_license(license))throw Error("invalid_license_format");
    auto result=call("activate",{{"license_key",license},{"product",product_},{"public_key",device_.public_key()}},"/api/v1/activate","",stop);
    accept(result);return {{"device_id",device_id_},{"session_id",session_id_}};
}
json Client::session(const std::string& license,const std::string& device_id,std::stop_token stop){
    auto hold=lock(stop);if(!valid_license(license)||!uuid(device_id))throw Error("invalid_input");
    auto result=call("session",{{"license_key",license},{"product",product_},{"device_id",device_id}},"/api/v1/sessions","",stop);
    accept(result);return {{"device_id",device_id_},{"session_id",session_id_}};
}
void Client::renew_locked(std::stop_token stop){
    if(refresh_.empty())throw Error("session_required");
    try{accept(call("renew",{{"refresh_token",refresh_}},"/api/v1/sessions/renew","",stop));}
    catch(...){erase(access_);erase(refresh_);throw;}
}
void Client::renew(std::stop_token stop){auto hold=lock(stop);renew_locked(stop);}
bool Client::authorize(const std::string& scope,std::stop_token stop){
    auto hold=lock(stop);
    if(!std::regex_match(scope,std::regex("[a-z][a-z0-9:_-]{0,63}")))throw Error("invalid_input");
    if(access_.empty()||expires_<std::chrono::steady_clock::now()+std::chrono::seconds(10))renew_locked(stop);
    try{
        auto result=call("authorize",{{"session_id",session_id_},{"product",product_},{"scope",scope}},"/api/v1/authorize",access_,stop);
        if(!result.contains("authorized")||!result["authorized"].is_boolean()||!result["authorized"].get<bool>())throw Error("malformed_response");
        return true;
    }catch(...){erase(access_);throw;}
}
void Client::logout(std::stop_token stop){
    auto hold=lock(stop);
    try{
        if(!refresh_.empty()&&(access_.empty()||expires_<=std::chrono::steady_clock::now()))renew_locked(stop);
        if(!access_.empty())call("logout",{{"session_id",session_id_}},"/api/v1/logout",access_,stop);
    }
    catch(...){erase(access_);erase(refresh_);throw;}
    erase(access_);erase(refresh_);
}
void Client::restore_refresh(const std::filesystem::path& file,std::stop_token stop){auto hold=lock(stop);erase(refresh_);refresh_=load_refresh(file);renew_locked(stop);save_refresh(file,refresh_);}
void Client::persist_refresh(const std::filesystem::path& file,std::stop_token stop){auto hold=lock(stop);save_refresh(file,refresh_);}
}
