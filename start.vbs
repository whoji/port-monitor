' Silently launch Local Port Monitor in the background (no console window)
Set fso = CreateObject("Scripting.FileSystemObject")
Set WshShell = CreateObject("WScript.Shell")
appDir = fso.GetParentFolderName(WScript.ScriptFullName)
WshShell.CurrentDirectory = appDir
WshShell.Run "pythonw.exe """ & appDir & "\server.py"" --port 9999", 0, False
