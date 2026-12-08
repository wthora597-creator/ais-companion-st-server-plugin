# AIS 本地伴侣 · SillyTavern 全平台服务端插件（v1.1.0）

纯 Node.js 18+ **零外部依赖**的 SillyTavern 服务端插件，支持 **Android Termux ARM64 / Windows x64 / Linux x64 & ARM64 / macOS**，无需额外安装和挂载伴侣 APK / EXE。

## 安装步骤（Termux / 电脑通用）

1. 进入 SillyTavern 根目录，克隆本仓库到 plugins/ais-companion（无需执行 
pm install）：
   `ash
   cd <SillyTavern目录>
   git clone https://github.com/wthora597-creator/ais-companion-st-server-plugin plugins/ais-companion
   `
2. 编辑 SillyTavern 根目录的 config.yaml，确保开启服务端插件：
   `yaml
   enableServerPlugins: true
   `
3. 重启 SillyTavern。

## 使用方法

- **自带完整网页控制台**：直接在浏览器打开 <你的酒馆地址>/api/plugins/ais-companion/ui（例如 http://127.0.0.1:8000/api/plugins/ais-companion/ui），按引导一键下载对应平台引擎、导入凭据并启动服务。
- **配合酒馆快捷扩展（可选，推荐）**：在 SillyTavern 顶部 **扩展 → 安装扩展** 粘贴：
  `
  https://github.com/wthora597-creator/ais-companion-st-extension
  `
  安装后即可在酒馆侧边栏直接查看状态、打开控制台并一键配置本地连接。
- **离线手动放引擎**：如网络受限，可从 [主仓库 Release](https://github.com/wthora597-creator/ais-companion/releases/tag/v1.1.0) 下载对应平台引擎（或安卓离线整合包），解压后将二进制放入 plugins/ais-companion/bin/ 并在控制台点击「重新扫描」。

## 移动端保活特性
- 内建环回网关支持 **请求级自动懒唤醒**（后台子进程被系统回收或空闲休眠后，下次发消息自动拉起并无缝回复）。
- Termux 下支持流式生成期按需 	ermux-wake-lock（生成结束 15 秒自动释放），减少锁屏断流且不长期耗电。
- 随 SillyTavern 关闭自动清理子进程，零孤儿残留。

主仓库与完整文档：https://github.com/wthora597-creator/ais-companion
