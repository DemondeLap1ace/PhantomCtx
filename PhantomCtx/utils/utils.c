#include <Windows.h>
#include <stdio.h>
#include "utils.h"

VOID helpPanel() {
    printf("\n\t\t+----------------------------------+\n");
    printf("\t\t|         PhantomCtx v1.0          |\n");
    printf("\t\t+----------------------------------+\n\n");

    printf("  Usage:\n");
    printf("\tPhantomCtx.exe -m [MODE] [OPTIONS]\n\n");

    printf("  Modes:\n");
    printf("\t-m recon\tDisplays information about the Activation Context DLL redirections\n");
    printf("\t\t\tof a running process or one to be spawned.\n\n");
    printf("\t-m gate\t\tValidate payload compatibility without starting the target.\n\n");
    printf("\t-m proxy\tAnalyze, generate, and verify target-specific forwarding proxies.\n\n");
    printf("\t-m spawn\tPerform Activation Context Hijacking using an on-disk executable\n");
    printf("\t\t\t(preferably a signed binary for OPSEC purposes).\n\n");
    printf("\t-m runtime\tPerform Activation Context Hijacking on an already running process.\n\n");
}

VOID helpPanelRecon() {
    printf("\n\t\t+----------------------------------+\n");
    printf("\t\t|         PhantomCtx v1.0          |\n");
    printf("\t\t+----------------------------------+\n\n");

    printf("  Usage:\n");
    printf("\tPhantomCtx.exe -m recon -s [SUBMODE] -p [PROCESS_NAME|PATH]\n\n");

    printf("  Submodes:\n");
    printf("\t-s spawn\tSpawn a process in suspended mode to retrieve its\n");
    printf("\t\t\tActivation Context DLL redirection information.\n\n");
    printf("\t-s runtime\tAttach to a currently running process to retrieve its\n");
    printf("\t\t\tActivation Context DLL redirection information.\n\n");

    printf("  Examples:\n");
    printf("\tPhantomCtx.exe -m recon -s spawn   -p .\\target.exe\n");
    printf("\tPhantomCtx.exe -m recon -s runtime -p target.exe\n\n");
}

VOID helpPanelGate() {
    printf("\n\t\t+----------------------------------+\n");
    printf("\t\t|         PhantomCtx v1.0          |\n");
    printf("\t\t+----------------------------------+\n\n");

    printf("  Usage:\n");
    printf("\tPhantomCtx.exe -m gate -p [PATH] -d [DLL] --dll-path [PAYLOAD]\n\n");

    printf("  Options:\n");
    printf("\t-p <PATH>\t\tPath to the target executable to inspect.\n");
    printf("\t-d <DLL>\t\tName of the DLL to replace.\n");
    printf("\t--dll-path <PATH>\tPath to the replacement payload DLL.\n\n");

    printf("  Examples:\n");
    printf("\tPhantomCtx.exe -m gate -p %%SystemRoot%%\\System32\\notepad.exe -d user32.dll --dll-path .\\custom.dll\n\n");
}

VOID helpPanelProxy() {
    printf("\n\t\t+----------------------------------+\n");
    printf("\t\t|         PhantomCtx v1.0          |\n");
    printf("\t\t+----------------------------------+\n\n");

    printf("  Usage:\n");
    printf("\tPhantomCtx.exe -m proxy -s [SUBMODE] -p [TARGET] -d [DLL] [OPTIONS]\n\n");

    printf("  Submodes:\n");
    printf("\t-s analyze\tInspect imports, resolve the original DLL, and report readiness.\n\n");
    printf("\t-s generate\tGenerate and build a target-specific forwarding proxy.\n\n");
    printf("\t-s verify\tVerify that a proxy forwards every required import correctly.\n\n");

    printf("  Options:\n");
    printf("\t-p <PATH>\t\tPath to the target executable.\n");
    printf("\t-d <DLL>\t\tName of the DLL to replace (e.g. user32.dll).\n");
    printf("\t--original-dll <PATH>\tOriginal DLL path or file name.\n");
    printf("\t--payload <PATH>\tOptional payload DLL to stage and start.\n");
    printf("\t--entry <NAME>\t\tOptional payload export, for example StartW.\n");
    printf("\t--out-dir <PATH>\tOutput directory for generate.\n");
    printf("\t--json <PATH>\t\tOptional JSON plan output.\n");
    printf("\t--all-exports <yes|no>\tUse full export surface; default is import closure plus one-level forwarders.\n");
    printf("\t--orig-name <NAME>\tStaged original module base; default is randomized.\n");
    printf("\t--dll-path <PATH>\tProxy DLL path for verify.\n\n");

    printf("  Examples:\n");
    printf("\tPhantomCtx.exe -m proxy -s analyze -p %%SystemRoot%%\\System32\\notepad.exe -d user32.dll\n");
    printf("\tPhantomCtx.exe -m proxy -s generate -p %%SystemRoot%%\\System32\\notepad.exe -d user32.dll --original-dll user32.dll --out-dir .\\proxy\n");
    printf("\tPhantomCtx.exe -m proxy -s verify -p .\\target.exe -d sample.dll --original-dll .\\proxy\\sample_orig.dll --dll-path .\\proxy\\sample.dll\n\n");
}

VOID helpPanelSpawn() {
    printf("\n\t\t+----------------------------------+\n");
    printf("\t\t|         PhantomCtx v1.0          |\n");
    printf("\t\t+----------------------------------+\n\n");

    printf("  Usage:\n");
    printf("\tPhantomCtx.exe -m spawn -s [SUBMODE] -p [PATH] [OPTIONS]\n\n");

    printf("  Submodes:\n");
    printf("\t-s steal-context\tSpawn a process and hijack its Activation Context\n");
    printf("\t\t\t\tby stealing the context from another running process.\n\n");

    printf("\t-s add-entry\t\tSpawn a process and hijack its Activation Context\n");
    printf("\t\t\t\tby adding a new DLL redirection entry.\n\n");

    printf("\t-s patch-entry\t\tSpawn a process and hijack its Activation Context\n");
    printf("\t\t\t\tby patching the path of an existing DLL redirection entry.\n\n");

    printf("  Options:\n");
    printf("\t-p <PATH>\t\tPath to the target executable to spawn.\n");
    printf("\t-d <DLL>\t\tName of the DLL to hijack (e.g. comctl32.dll).\n");
    printf("\t--dll-path <PATH>\tPath to the custom DLL to load.\n\n");

    printf("  steal-context Options:\n");
    printf("\t--steal-from <NAME>\tProcess name to steal the Activation Context from.\n\n");

    printf("  Examples:\n");
    printf("\tPhantomCtx.exe -m spawn -s steal-context  -p .\\program.exe --steal-from explorer.exe -d crypt32.dll --dll-path .\\custom.dll\n");
    printf("\tPhantomCtx.exe -m spawn -s add-entry      -p .\\program.exe -d crypt32.dll --dll-path .\\custom.dll\n");
    printf("\tPhantomCtx.exe -m spawn -s patch-entry    -p .\\program.exe -d comctl32.dll --dll-path .\\custom.dll\n\n");
}

VOID helpPanelRuntime(){
    printf("\n\t\t+----------------------------------+\n");
    printf("\t\t|         PhantomCtx v1.0          |\n");
    printf("\t\t+----------------------------------+\n\n");

    printf("  Usage:\n");
    printf("\tPhantomCtx.exe -m runtime -s [SUBMODE] -p [PROCESS_NAME] [OPTIONS]\n\n");

    printf("  Submodes:\n");
    printf("\t-s steal-context\tHijack the Activation Context of a running process\n");
    printf("\t\t\t\tby stealing the context from another running process.\n\n");

    printf("\t-s add-entry\t\tHijack the Activation Context of a running process\n");
    printf("\t\t\t\tby adding a new DLL redirection entry.\n\n");

    printf("\t-s patch-entry\t\tHijack the Activation Context of a running process\n");
    printf("\t\t\t\tby patching the path of an existing DLL redirection entry.\n\n");

    printf("  Options:\n");
    printf("\t-p <PROCESS_NAME>\tName of the already running target process (e.g. notepad.exe).\n");
    printf("\t-d <DLL>\t\tName of the DLL to hijack (e.g. comctl32.dll).\n");
    printf("\t--dll-path <PATH>\tPath to the custom DLL to load.\n\n");

    printf("  steal-context Options:\n");
    printf("\t--steal-from <NAME>\tProcess name to steal the Activation Context from.\n\n");

    printf("  Examples:\n");
    printf("\tPhantomCtx.exe -m runtime -s steal-context  -p program.exe --steal-from explorer.exe -d crypt32.dll --dll-path .\\custom.dll\n");
    printf("\tPhantomCtx.exe -m runtime -s add-entry      -p program.exe -d crypt32.dll --dll-path .\\custom.dll\n");
    printf("\tPhantomCtx.exe -m runtime -s patch-entry    -p program.exe -d comctl32.dll --dll-path .\\custom.dll\n\n");
}
