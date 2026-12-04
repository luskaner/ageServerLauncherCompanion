/*
 * XInput 1.4 forwarder for Windows 7.
 *
 * The gbe_fork VS2022 emulator imports XINPUT1_4.dll, a system component from
 * Windows 8 on. Windows 7 has XInput 1.3 (xinput1_3.dll) instead, and both
 * export the functions the emulator uses under the same ordinals. This DLL
 * carries the XInput 1.4 name and forwards every call to xinput1_3.dll, so it
 * is not a system file renamed and passed off as another one.
 *
 * The exports use the ordinals of the real xinput1_4.dll, because the emulator
 * imports XInputGetState and XInputSetState by ordinal (2 and 3).
 *
 * XInputGetAudioDeviceIds (ordinal 10) is left out: XInput 1.3 has no function
 * to forward it to, and the emulator does not import it.
 */
#pragma comment(linker, "/export:XInputGetState=xinput1_3.XInputGetState,@2")
#pragma comment(linker, "/export:XInputSetState=xinput1_3.XInputSetState,@3")
#pragma comment(linker, "/export:XInputGetCapabilities=xinput1_3.XInputGetCapabilities,@4")
#pragma comment(linker, "/export:XInputEnable=xinput1_3.XInputEnable,@5")
#pragma comment(linker, "/export:XInputGetBatteryInformation=xinput1_3.XInputGetBatteryInformation,@7")
#pragma comment(linker, "/export:XInputGetKeystroke=xinput1_3.XInputGetKeystroke,@8")

/*
 * The linker needs an object file to write the DLL, but this file has no code:
 * the exports above are forwarders, resolved by the loader at run time.
 */
void xinput1_4_forwarder_placeholder(void) {}
