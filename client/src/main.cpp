#include "licensing.hpp"
#include <iostream>

int wmain(int argc,wchar_t** argv){
    if(argc<2||argc>3){std::cerr<<"Usage: loader_example.exe https://license.example.com [--new-device]\n";return 2;}
    try{
        auto transport=std::make_shared<licensing::WinHttpTransport>(argv[1]);
        if(argc==3){
            if(std::wstring(argv[2])!=L"--new-device")return 2;
            std::cout<<"Only use this after an administrator device reset. It retires this user's shared local device key.\nType REBIND to continue: ";
            std::string confirmation;std::getline(std::cin,confirmation);if(confirmation!="REBIND")return 2;
            licensing::DeviceKey::remove_local(L"LicenseControl.CustomerDevice.v1");
        }
        licensing::Client client(transport,"starter",L"LicenseControl.CustomerDevice.v1");
        std::cout<<"License key (32 decimal digits): ";std::string key;std::getline(std::cin,key);
        if(!licensing::valid_license(key))throw licensing::Error("invalid_license_format");
        auto enrolled=client.activate(key);
        SecureZeroMemory(key.data(),key.size());key.clear();
        // Only public IDs are returned. Access and refresh credentials remain inside the client.
        std::cout<<"Device enrolled.\n";
        if(client.authorize("resource:read"))std::cout<<"Server authorization accepted.\n";
        client.renew();
        client.logout();
        return 0;
    }catch(const licensing::Error& error){
        const std::string code=error.what();
        if(code=="license_expired")std::cerr<<"License expired. Request renewal.\n";
        else if(code=="license_suspended")std::cerr<<"License suspended. Contact support.\n";
        else if(code=="license_revoked")std::cerr<<"License permanently revoked.\n";
        else if(code=="invalid_license"||code=="invalid_license_format")std::cerr<<"License key was not accepted.\n";
        else if(code=="product_denied")std::cerr<<"This license does not include access to this project.\n";
        else if(code=="device_limit")std::cerr<<"Device limit reached. Contact support for a device reset.\n";
        else if(code=="session_limit")std::cerr<<"Session limit reached. Sign out of another session or contact support.\n";
        else std::cerr<<"Authorization denied: "<<code<<" (HTTP "<<error.status<<").\n";
        // Never log bodies, keys, authorization headers, refresh credentials or signatures.
        return 1;
    }catch(const std::exception&){std::cerr<<"Authorization denied: client_error.\n";return 1;}
}
