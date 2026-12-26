#include "licensing.hpp"
#include <functional>
#include <iostream>
#include <vector>
using namespace licensing;
static int failures=0;
void expect(bool ok,const char* label){if(!ok){std::cerr<<"FAIL "<<label<<"\n";++failures;}}
void error(const std::function<void()>& fn,const std::string& wanted){
    try{fn();expect(false,wanted.c_str());}catch(const Error& e){expect(e.what()==wanted,wanted.c_str());}
}
class Fake final:public Transport{
public:
    int calls=0;
    std::vector<Response> responses;
    bool timeout=false;
    Response post(const std::string&,const json&,const std::string&,std::stop_token)override{
        ++calls;if(timeout)throw Error("timeout");
        if(responses.empty())throw Error("unexpected_request");
        auto response=responses.front();responses.erase(responses.begin());return response;
    }
};
int main(int argc,char** argv){
    if(argc==2&&std::string(argv[1])=="--interop"){
        DeviceKey key(L"Example.Licensing.Test.v1");
        std::cout<<json({{"public_key",key.public_key()},{"message","cross-language-proof-v1"},{"signature",key.sign("cross-language-proof-v1")}}).dump();
        return 0;
    }
    expect(valid_license("00000000000000000000000000000000"),"leading zero key");
    expect(!valid_license(std::string(31,'1')),"length");
    expect(!valid_license(std::string(31,'1')+"x"),"digits only");
    error([]{WinHttpTransport transport(L"http://localhost");},"https_origin_required");
    error([]{WinHttpTransport transport(L"https://user:pass@example.com");},"https_origin_required");
    error([]{parse_response({200,"<html>no</html>"});},"malformed_response");
    error([]{parse_response({200,"[]"});},"malformed_response");
    error([]{parse_response({200,std::string(32769,'x')});},"response_too_large");
    error([]{parse_response({200,std::string(18,'[')+std::string(18,']')});},"malformed_response");
    error([]{parse_response({403,R"({"error":{"code":"license_revoked"}})"});},"license_revoked");
    error([]{parse_response({503,R"({"error":{"code":"secret\nunsafe"}})"});},"service_unavailable");
    auto fake=std::make_shared<Fake>();
    Client client(fake,"loader",L"Example.Licensing.Test.v1");
    error([&]{client.activate("123");},"invalid_license_format");expect(fake->calls==0,"invalid key never sent");
    fake->timeout=true;
    error([&]{client.activate(std::string(32,'0'));},"timeout");expect(fake->calls==3,"bounded challenge retries");
    std::stop_source cancelled;cancelled.request_stop();
    error([&]{client.activate(std::string(32,'0'),cancelled.get_token());},"cancelled");expect(fake->calls==3,"cancelled before network");
    fake->timeout=false;fake->responses={{200,R"({"challenge_id":5,"message":[]})"}};
    error([&]{client.activate(std::string(32,'0'));},"malformed_response");
    DeviceKey key(L"Example.Licensing.Test.v1");expect(key.public_key().at("x").get<std::string>().size()==43,"P256 public key");
    expect(key.sign("test").size()==86,"raw signature");
    {DeviceKey temporary(L"Example.Licensing.Test.Delete.v1");}
    expect(DeviceKey::remove_local(L"Example.Licensing.Test.Delete.v1"),"explicit local key retirement");
    expect(!DeviceKey::remove_local(L"Example.Licensing.Test.Delete.v1"),"missing key retirement is harmless");
    const auto file=std::filesystem::temp_directory_path()/L"licensing-client-test.dpapi";
    save_refresh(file,std::string(43,'a'));expect(load_refresh(file)==std::string(43,'a'),"DPAPI round trip");
    std::filesystem::remove(file);
    if(failures)return 1;std::cout<<"Client tests passed\n";return 0;
}
