# VPN routing rules

Сначала блокируются рекламные домены. VPN используется только для выбранных сервисов. Остальной трафик идёт напрямую.

## Фильтр рекламы

Shadowrocket сначала применяет встроенные правила REJECT, затем два обновляемых списка RULE-SET. Сборщик выбирает доменные правила из семи рекламных разделов AdGuard DNS без обязательного совпадения с HaGeZi. Сохраняются исключения, защита важных сервисов и отдельные ручные блокировки. Дополнительно проверяются две записи из разделов Tracking Protection и EasyList — `weborama-tech.ru` и `adlooxtracking.com`. В шаблоне отдельно блокируется `adlooxtracking.ru` с поддоменами. На RUTUBE заблокированы только точные адреса `a`, `ssp`, `yast` и `goya` в зоне `rutube.ru`. Плеер `bl.rutube.ru` и адреса `rtbcdn.ru` остаются доступны. Для Happ из того же основного конфига GitHub Actions собирает группу geosite:alexclubs-block в geosite.dat. Порядок проверки в Happ — Block → Direct → Proxy. Отдельной блокировки IP нет. Правила не удаляют рекламу, которая загружается с того же домена, что и видео.

[Исходные списки, алгоритм отбора и лицензия GPL-3.0](https://github.com/Alesnyt/vpn_rules/tree/test-ads/ads). Ветка test-ads служит источником двух файлов данных для обеих сборок. Основной конфиг обновляется из main. [Обновление Happ](happ/REMOTE.md).

## Shadowrocket

[Постоянная ссылка на vpn_rules.conf](https://raw.githubusercontent.com/Alesnyt/vpn_rules/main/vpn_rules.conf)

В Shadowrocket обновить конфигурацию по ссылке и выбрать режим **Config / Конфигурация**. DIRECT действует на устройстве: трафик не проходит через RU, FR или KZ. Режим глобального прокси отменяет эту селективную маршрутизацию.

### Telegram и Instagram

В шаблоне указаны [сети Telegram](https://core.telegram.org/resources/cidr.txt), дополнительный диапазон AS62041, пять автономных систем Telegram и домены обоих сервисов. При изменениях официального списка нужно сверить явные диапазоны в шаблоне и тестах.

Для Instagram включена общая сеть Meta AS32934. Через прокси могут идти также Facebook, Messenger и WhatsApp. Ежедневная сборка добавляет в Shadowrocket IPv4 и IPv6 из RIPEstat на случай устаревшей базы ASN. При временном сбое после повторных запросов используется последний проверенный снимок из `happ-data`. Happ получает сети в `geoip.dat`, доменные правила в `geosite.dat`.

Правила выбирают выход по известному домену или IP. Звонки с прямым соединением между пользователями и сторонние узлы вне списков могут использовать другой маршрут.

### Автоматическое пополнение списков блокировок РФ

**Единый публикуемый конфиг — [vpn_rules.conf](https://raw.githubusercontent.com/Alesnyt/vpn_rules/main/vpn_rules.conf).**
Он автоматически собирается из [vpn_rules.base.conf](vpn_rules.base.conf) (ручные правила) и двух curated-источников: [Re:filter community](https://github.com/1andrevich/Re-filter-lists/blob/main/community.lst) и [Antifilter community](https://github.com/runetfreedom/russia-blocked-geosite/blob/release/antifilter-download-community.txt). Они охватывают множество ресурсов, заблокированных в РФ или ограничивающих российские IP. Массовый Antifilter на ~700 тысяч доменов **не используется**.

- **Ручные изменения:** вносить только в `vpn_rules.base.conf`; `vpn_rules.conf` генерируется и будет перезаписан при следующем запуске.
- **Приоритет:** существующие ручные PROXY сохраняются, новые автоматические PROXY добавляются перед DIRECT-группами, после них остаются российские сервисы, `.ru`, `.su`, `.рф`, `GEOIP,RU,DIRECT` и `FINAL,DIRECT`.
- **Защита DIRECT:** домены из российских зон и пересекающиеся с ручными DIRECT-исключениями отсеиваются до публикации; явные старые PROXY-исключения вроде `google.ru` сохраняют приоритет.
- **Обновление:** [GitHub Actions](https://github.com/Alesnyt/vpn_rules/actions/workflows/auto-rules.yml) проверяет источники ежедневно в 05:27 МСК и при изменении ручного исходника; перед коммитом выполняются тесты Shadowrocket и конвертера Happ.
- **Связка с Happ:** после успешного коммита генерируется новая версия в ветке `happ-data` штатным workflow. Push от встроенного GitHub-токена сам по себе не запускает другие workflows, поэтому сборка Happ вызывается явно.
- **Если внешний источник недоступен/аномален или тест не прошёл**, предыдущий опубликованный конфиг остаётся без изменений.

Проверки локально: `python3 scripts/test_update_rules.py`, затем `python3 scripts/update_rules.py` (загрузит новые списки), `python3 happ/test_remote.py`. Это выборочная маршрутизация, а не «умный» детектор доступности: внешние списки могут содержать ошибки, а неописанные блокировки будут идти DIRECT. Новые сайты при необходимости добавляются вручную в базовый конфиг.

### Прямой доступ к российским и СНГ-сервисам

Явные DIRECT-правила охватывают домены и все их поддомены:

`su`, `xn--p1ai`, `moscow`, `ya.cc`, `yandex.com`, `yandex.net`, `yango.com`, `vk.com`, `vk.cc`, `mvk.com`, `mycdn.me`, `my.com`, `my.games`, `ok.me`, `kaspersky.com`, `ozon.com`, `ozon.by`, `ozon.kz`, `wildberries.by`, `wildberries.kz`, `2gis.com`, `magnit.com`, `fix-price.com`, `x5.tech`, `megafon.com`, `moex.com`, `okko.tv`, `okko.sport`, `boosty.to`, `lenta.com`, `premier.one`, `hh.by`, `hh.kz`, `mosmetro.tech`, `avs.io`.

**`meduza.io` и его поддомены — PROXY**, через выбранный VPN-профиль. Существующие явные PROXY-исключения (например, `google.ru`) имеют приоритет перед общими DIRECT-зонами. Всё остальное по-прежнему DIRECT по умолчанию.

### AgentRouter через VPN

`agentrouter.org` и все его поддомены (API, портал, документация, статика) — PROXY. Также добавлены LinuxDO OAuth (`linux.do` с поддоменами), точные хосты Umami (`cloud.umami.is`, `gateway.umami.is`, `eu.umami.is`, `api-gateway.umami.dev`, `api-gateway-eu.umami.dev`) и обнаруженный ресурс `lf3-static.bytednsdoc.com`. Используемые GitHub OAuth и Google Tag Manager уже покрыты прежними PROXY-правилами. Общие CDN целиком не перенаправляются. Состав проверен по публичной странице, настройкам входа и файлам приложения; новые внешние зависимости могут потребовать дополнения списка.

## Happ — пользовательские обновляемые списки

[Установка, обновления и отключение](happ/REMOTE.md)

[Первичная установка AlexClubs Selective](https://raw.githubusercontent.com/Alesnyt/vpn_rules/happ-data/IMPORT-HAPP.txt) — открыть в браузере, скопировать **содержимое страницы, не HTTPS-адрес**, затем импортировать маршрутизацию из буфера в Happ и выбрать свои серверы.

[Текущие списки для просмотра](https://raw.githubusercontent.com/Alesnyt/vpn_rules/happ-data/rules.json)

Это публичные правила, **не VPN-подписка**. Учётных данных и доступа к VPN эти файлы не предоставляют.

### Обновления

Редактировать **vpn_rules.base.conf** в ветке `main`: генератор обновит `vpn_rules.conf` для Shadowrocket и пересоберёт из него внешние GeoSite/GeoIP-списки в ветке `happ-data`. Happ получает их по постоянным адресам через обновление геофайлов; повторно импортировать профиль при изменении доменов/IP не требуется.

**Автообновление через подписку Happ:** серверный таймер проверяет GitHub дважды в сутки: в 09:00 и 21:00 по Москве и передаёт [SUBSCRIPTION-HAPP.txt](https://raw.githubusercontent.com/Alesnyt/vpn_rules/happ-data/SUBSCRIPTION-HAPP.txt) в заголовке `Routing`. Это тот же профиль с именем AlexClubs Selective и меткой версии `LastUpdated`; DNS и маршруты не меняются. На iPhone для подписки AlexClubs включить автообновление и «Обновить при открытии». При новой версии Happ скачает GeoSite/GeoIP по сохранённым адресам. Настройка конкретного сервера и проверка телефона описаны в [инструкции](happ/REMOTE.md#автообновление-через-подписку-alexclubs).

Используется `routing/add`, не `routing/onadd`; выбор активного профиля остаётся в Happ. Отдельный ручной импорт по IMPORT-HAPP.txt сохранён. Автообновление зависит от запуска и фоновой работы приложения; точное время в фоне iOS не гарантируется.

[Статус сборки](https://github.com/Alesnyt/vpn_rules/actions/workflows/happ-lists.yml). При ошибке сохраняется последняя опубликованная версия. Старый [статичный v1](happ/README.md) оставлен для истории и больше не является рекомендуемым способом установки.

**DNS-исключения Happ:** `dns.google` / `8.8.8.8` и `dns10.quad9.net` / `9.9.9.10` сохраняют прежний DIRECT. Конвертер исключает только эти точные IP из широких ASN-сетей PROXY, не весь Google. Остальные Google-домены и сети идут через VPN согласно исходнику. Настройки DNS и импортируемый профиль не меняются; действующему **AlexClubs Selective** достаточно обновить GeoSite/GeoIP и переподключиться. [Подробности и диагностика](happ/REMOTE.md#dns-и-широкие-правила-google).
