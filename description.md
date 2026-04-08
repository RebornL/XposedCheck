# 需求描述
希望实现一个安卓应用，可以在运行的时候检测自身是否被Xposed/Lsposed/Lspatch/Npatch等应用篡改过，可以通过签名的方式，但是要注意，这些工具一般具备绕过PM的能力导致无法获取到真实篡改后的签名值，建议参考MT管理器获取到APK真实的签名值和Certificate Subject，不会被PM Hook。界面实现上，可以展示对比Java PackageManager方式获取的签名值进行展示。
其中，Npatch篡改过的APK是[text](patchApk/app-debug-538-npatched.apk)，Lspatch篡改过的APK是[text](patchApk/base-398-lspatched.apk)，可以用来研究Npatch和Lspatch篡改过后的APK有什么特征。
最后本地adb和gradle环境已经配置，且连接上一台安卓手机，可以获取日志进行调试验证。如果需要篡改后的APK进行日志调试，可以通知我篡改安装APK，然后继续调试验证。