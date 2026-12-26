# Loon 签到合集

个人 Loon 签到插件合集，陆续添加中。

## 插件

| 应用 | 插件 | 安装地址 |
| --- | --- | --- |
| 中国移动（多号） | CMCC-Multi.plugin | https://raw.githubusercontent.com/GitJuZi/loon-checkin/main/plugin/CMCC-Multi.plugin |
| 中国移动（单号） | CMCC.plugin | https://raw.githubusercontent.com/GitJuZi/loon-checkin/main/plugin/CMCC.plugin |
| 高德地图 | Amap.plugin | https://raw.githubusercontent.com/GitJuZi/loon-checkin/main/plugin/Amap.plugin |

## 中国移动

多号版每天 00:01、00:11 拆分各跑一号，手动运行一次只跑一个未跑的号；单号版每天 00:01 全量。周六 12:05 只跑福利活动抽奖。内容包括签到领奖、AI豆任务与话费券兑换、评价奖励、周三充值日、福利活动、日日领好礼、周周有好礼、AI豆苗。每次运行用本地抓取的登录模板现签新会话，模板约 30 天有效，退出/重登后冷启动 App 重新抓取。多号版与单号版不要同时开启。需要 MITM `client.app.coc.10086.cn` 并信任 Loon CA。

## 高德地图

每天 01:00 打车福利里程 + 会员成长值签到。抓取需打开高德 App 打车福利中心和「我的」会员等级入口各一次。脚本为上游第三方 [MaYIHEI/paperclip](https://github.com/MaYIHEI/paperclip)，本仓库只提供插件外壳。
