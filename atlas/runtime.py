"""Opt-in user startup and a Windows notification-area controller."""
import ctypes
import os
import subprocess
import sys
import threading
from pathlib import Path

RUN_KEY=r'Software\Microsoft\Windows\CurrentVersion\Run'
RUN_VALUE='AtlasMercyTechnology'


def startup_command():
    if getattr(sys,'frozen',False):args=[sys.executable,'--background']
    else:
        executable=Path(sys.executable)
        if executable.name.lower()=='python.exe' and executable.with_name('pythonw.exe').exists():executable=executable.with_name('pythonw.exe')
        args=[str(executable),str(Path(__file__).resolve().parent.parent/'app.py'),'--background']
    return subprocess.list2cmdline(args)


def startup_state():
    if os.name!='nt':return {'available':False,'enabled':False}
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,RUN_KEY) as key:value,_=winreg.QueryValueEx(key,RUN_VALUE)
    except FileNotFoundError:value=''
    return {'available':True,'enabled':value==startup_command(),'command_matches':not value or value==startup_command()}


def set_startup(enabled):
    if os.name!='nt' or type(enabled) is not bool:raise ValueError('Démarrage automatique Windows uniquement.')
    import winreg
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER,RUN_KEY) as key:
        if enabled:winreg.SetValueEx(key,RUN_VALUE,0,winreg.REG_SZ,startup_command())
        else:
            try:winreg.DeleteValue(key,RUN_VALUE)
            except FileNotFoundError:pass
    return startup_state()


class Tray:
    def __init__(self,show,pause,quit_app):self.show=show;self.pause=pause;self.quit_app=quit_app;self.thread=None;self.hwnd=None;self.error=''
    def start(self):
        if os.name!='nt':return
        self.thread=threading.Thread(target=self._run,daemon=True);self.thread.start()
    def _run(self):
        try:self._windows()
        except Exception as exc:self.error=str(exc);self.hwnd=None
    def _windows(self):
        from ctypes import wintypes
        user=ctypes.WinDLL('user32',use_last_error=True);shell=ctypes.WinDLL('shell32',use_last_error=True);kernel=ctypes.WinDLL('kernel32',use_last_error=True)
        CALLBACK=ctypes.WINFUNCTYPE(ctypes.c_ssize_t,wintypes.HWND,wintypes.UINT,wintypes.WPARAM,wintypes.LPARAM)
        class WNDCLASS(ctypes.Structure):_fields_=[('style',wintypes.UINT),('proc',CALLBACK),('cls_extra',ctypes.c_int),('wnd_extra',ctypes.c_int),('instance',wintypes.HINSTANCE),('icon',wintypes.HICON),('cursor',wintypes.HANDLE),('background',wintypes.HBRUSH),('menu',wintypes.LPCWSTR),('name',wintypes.LPCWSTR)]
        class NOTIFY(ctypes.Structure):_fields_=[('size',wintypes.DWORD),('window',wintypes.HWND),('id',wintypes.UINT),('flags',wintypes.UINT),('callback',wintypes.UINT),('icon',wintypes.HICON),('tip',wintypes.WCHAR*128),('state',wintypes.DWORD),('state_mask',wintypes.DWORD),('info',wintypes.WCHAR*256),('version',wintypes.UINT),('title',wintypes.WCHAR*64),('info_flags',wintypes.DWORD),('guid',ctypes.c_byte*16),('balloon_icon',wintypes.HICON)]
        user.DefWindowProcW.argtypes=[wintypes.HWND,wintypes.UINT,wintypes.WPARAM,wintypes.LPARAM];user.DefWindowProcW.restype=ctypes.c_ssize_t
        user.CreateWindowExW.argtypes=[wintypes.DWORD,wintypes.LPCWSTR,wintypes.LPCWSTR,wintypes.DWORD,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_int,wintypes.HWND,wintypes.HMENU,wintypes.HINSTANCE,ctypes.c_void_p];user.CreateWindowExW.restype=wintypes.HWND
        user.RegisterClassW.argtypes=[ctypes.POINTER(WNDCLASS)];user.LoadIconW.argtypes=[wintypes.HINSTANCE,ctypes.c_void_p];user.LoadIconW.restype=wintypes.HICON
        user.CreatePopupMenu.restype=wintypes.HMENU;user.AppendMenuW.argtypes=[wintypes.HMENU,wintypes.UINT,ctypes.c_size_t,wintypes.LPCWSTR]
        user.TrackPopupMenu.argtypes=[wintypes.HMENU,wintypes.UINT,ctypes.c_int,ctypes.c_int,ctypes.c_int,wintypes.HWND,ctypes.c_void_p];user.TrackPopupMenu.restype=wintypes.UINT
        user.DestroyMenu.argtypes=[wintypes.HMENU];user.SetForegroundWindow.argtypes=[wintypes.HWND];user.PostMessageW.argtypes=[wintypes.HWND,wintypes.UINT,wintypes.WPARAM,wintypes.LPARAM]
        user.DestroyWindow.argtypes=[wintypes.HWND];user.GetMessageW.argtypes=[ctypes.POINTER(wintypes.MSG),wintypes.HWND,wintypes.UINT,wintypes.UINT]
        user.TranslateMessage.argtypes=[ctypes.POINTER(wintypes.MSG)];user.DispatchMessageW.argtypes=[ctypes.POINTER(wintypes.MSG)];user.DispatchMessageW.restype=ctypes.c_ssize_t
        user.RegisterWindowMessageW.argtypes=[wintypes.LPCWSTR];kernel.GetModuleHandleW.argtypes=[wintypes.LPCWSTR]
        user.LoadImageW.argtypes=[wintypes.HINSTANCE,wintypes.LPCWSTR,wintypes.UINT,ctypes.c_int,ctypes.c_int,wintypes.UINT];user.LoadImageW.restype=wintypes.HANDLE;user.DestroyIcon.argtypes=[wintypes.HICON]
        shell.Shell_NotifyIconW.argtypes=[wintypes.DWORD,ctypes.POINTER(NOTIFY)];kernel.GetModuleHandleW.restype=wintypes.HINSTANCE
        instance=kernel.GetModuleHandleW(None);name='AtlasTray'+str(os.getpid());message=0x8000+41;taskbar=user.RegisterWindowMessageW('TaskbarCreated')
        notify=NOTIFY();notify.size=ctypes.sizeof(notify)
        def invoke(fn):threading.Thread(target=fn,daemon=True).start()
        def procedure(hwnd,event,wparam,lparam):
            try:
                if event==taskbar:shell.Shell_NotifyIconW(0,ctypes.byref(notify))
                if event==message:
                    if lparam==0x203:invoke(self.show)
                    if lparam==0x205:
                        menu=user.CreatePopupMenu()
                        for identifier,label in [(1,'Ouvrir Atlas'),(2,'Suspendre / reprendre les sauvegardes automatiques'),(3,'Quitter quand les opérations sont terminées')]:user.AppendMenuW(menu,0,identifier,label)
                        point=wintypes.POINT();user.GetCursorPos(ctypes.byref(point));user.SetForegroundWindow(hwnd);chosen=user.TrackPopupMenu(menu,0x100|0x2,point.x,point.y,0,hwnd,None);user.DestroyMenu(menu)
                        if chosen in {1,2,3}:invoke({1:self.show,2:self.pause,3:self.quit_app}[chosen])
                    return 0
                if event==0x10:
                    shell.Shell_NotifyIconW(2,ctypes.byref(notify));user.DestroyWindow(hwnd);return 0
                if event==2:user.PostQuitMessage(0);return 0
            except Exception:pass
            return user.DefWindowProcW(hwnd,event,wparam,lparam)
        callback=CALLBACK(procedure);windowclass=WNDCLASS();windowclass.proc=callback;windowclass.instance=instance;windowclass.name=name
        if not user.RegisterClassW(ctypes.byref(windowclass)):raise ctypes.WinError(ctypes.get_last_error())
        self.hwnd=user.CreateWindowExW(0,name,'Atlas background',0,0,0,0,0,None,None,instance,None)
        if not self.hwnd:raise ctypes.WinError(ctypes.get_last_error())
        icon_path=Path(getattr(sys,'_MEIPASS',Path(__file__).resolve().parent.parent))/'assets/atlas.ico'
        own_icon=user.LoadImageW(None,str(icon_path),1,20,20,0x10)
        notify.window=self.hwnd;notify.id=1;notify.flags=1|2|4;notify.callback=message;notify.icon=own_icon or user.LoadIconW(None,ctypes.c_void_p(32512));notify.tip='Atlas · Mercy Technology · Sauvegardes et suivi local'
        if not shell.Shell_NotifyIconW(0,ctypes.byref(notify)):raise ctypes.WinError(ctypes.get_last_error())
        msg=wintypes.MSG()
        while user.GetMessageW(ctypes.byref(msg),None,0,0)>0:user.TranslateMessage(ctypes.byref(msg));user.DispatchMessageW(ctypes.byref(msg))
        if own_icon:user.DestroyIcon(own_icon)
        self.hwnd=None
    def close(self):
        if self.hwnd:ctypes.windll.user32.PostMessageW(ctypes.c_void_p(self.hwnd),0x10,0,0)
