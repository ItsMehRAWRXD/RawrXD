#include "debug/Win32CommandLine.hpp"
#include <iostream>
using namespace RawrXD::Debug;
int main(){int fails=0;int checks=0; auto chk=[&](bool ok,const char* label){++checks;if(!ok){++fails;std::cerr<<"FAIL "<<label<<'\n';}};
chk(QuoteWindowsArgument("plain")=="plain","plain");
chk(QuoteWindowsArgument("")=="\"\"","empty");
chk(QuoteWindowsArgument("a b")=="\"a b\"","spaces");
chk(QuoteWindowsArgument("a\tb")=="\"a\tb\"","tab");
chk(QuoteWindowsArgument("a\"b")=="\"a\\\"b\"","embedded quote");
chk(QuoteWindowsArgument("a\\\"b")=="\"a\\\\\\\"b\"","slashes before quote");
chk(QuoteWindowsArgument("a b\\")=="\"a b\\\\\"","trailing slash");
chk(BuildWindowsCommandLine("C:\\Program Files\\app.exe", {"a b","","hi"}) == "\"C:\\Program Files\\app.exe\" \"a b\" \"\" hi","build args");
chk(BuildWindowsCommandLine("x.exe",{},"--legacy raw")=="x.exe --legacy raw","legacy args");
std::cout<<"WIN32_COMMAND_LINE_CHECKS="<<checks<<" FAIL="<<fails<<'\n';return fails?1:0;}
