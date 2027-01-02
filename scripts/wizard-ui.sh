# shellcheck shell=bash
# Texts are prose: typographic quotes (’) are text, not shell quotes; variables are used by setup-wizard.sh.
# shellcheck disable=SC1112,SC2034
# Texts and screens of the setup wizard. Sourced by setup-wizard.sh every time: the texts serve the
# plain questions too; the screens (whiptail) are used when a terminal and whiptail are there.
# 0.44: check the server -> ask (quick or every setting, in groups) -> summary -> install under one
# progress bar (the kernel module build included) -> a final screen. Nothing changes before "Install".

WIZ_LANG="${AWG31_LANG:-ru}"
WIZ_LOG="${AWG31_INSTALL_LOG:-/var/log/awg31-install.log}"
WIZ_TTY="${AWG31_TTY:-/dev/tty}"
WIZ_GAUGE_PID=''
WIZ_GAUGE_FIFO=''
WIZ_CHECKS=()          # "ok|text", "warn|text", "fail|text" from wiz_syscheck
WIZ_BLOCKED=0

# ---------------------------------------------------------------- texts
declare -A T_ru=(
  [backtitle]='AmneziaWG 3.1 Console — установка'
  [lang_title]='Язык / Language' [lang_text]='Язык мастера установки'
  [welcome_title]='Добро пожаловать'
  [check_title]='Проверка сервера'
  [check_text]='Мастер поставит VPN AmneziaWG 3.1 (модуль ядра, без Docker) и веб-панель. Сначала — что он увидел на этом сервере; ничего не меняется, пока вы не нажмёте «Установить».'
  [check_blocked]='Установка на этом сервере невозможна — исправьте пункты, отмеченные ✗, и запустите команду ещё раз.'
  [chk_os]='Система: %s' [chk_arch]='Процессор: %s'
  [chk_kernel_built]='Ядро %s: модуль AmneziaWG 3.1 уже собран' [chk_kernel_headers]='Ядро %s: заголовки есть, модуль будет собран (2–5 минут)'
  [chk_kernel_noheaders]='Ядро %s: заголовки будут установлены, затем модуль соберётся (2–5 минут)'
  [chk_sb_on]='Secure Boot включён: после сборки модуля понадобится зарегистрировать ключ (MOK) и перезагрузиться через консоль провайдера'
  [chk_sb_off]='Secure Boot: выключен' [chk_sb_unknown]='Secure Boot: состояние неизвестно'
  [chk_mem]='Память: %s МиБ' [chk_mem_low]='Память: %s МиБ — сборка модуля может идти долго; при ошибке добавьте swap'
  [chk_disk]='Свободно на диске: %s ГиБ' [chk_disk_low]='Свободно на диске: %s ГиБ — нужно хотя бы 1 ГиБ'
  [chk_github]='github.com доступен (исходники модуля и утилит)' [chk_github_fail]='github.com недоступен — модуль и утилиты AmneziaWG не скачать'
  [chk_ip]='Публичный адрес: %s (интерфейс %s)' [chk_ip_nat]='Адрес сервера %s, на интерфейсе %s частный %s: сервер за NAT — пробросьте к нему UDP-порт VPN'
  [chk_ip_none]='Публичный IPv4 не определён: укажите адрес сервера для клиентов вручную'
  [chk_route_none]='Нет маршрута по умолчанию: клиентам не выйти в интернет'
  [chk_fw]='Файрвол %s включён: мастер предложит открыть в нём UDP-порт VPN' [chk_fw_none]='Фильтрация INPUT через iptables не обнаружена. Проверьте nftables и файрвол провайдера.'
  [fw_check]='Не удалось однозначно определить файрвол. Проверьте INPUT вручную.'
  [fw_review]='Проверка портов · iptables' [fw_apply]='Применить правила при установке и восстанавливать при загрузке?'
  [fw_sub]='Разрешить HTTPS со всех IPv4 для подписок? Вход останется по списку Nginx. При отказе подписки с других IP могут не работать.'
  [allow_count]='Адресов и сетей: %s' [allow_view]='Просмотреть список' [allow_edit]='Изменить'
  [allow_keys]='Прокрутка: ↑ ↓ PgUp PgDn' [panel_local]='Внутренний адрес панели'
  [chk_docker]='Найден Docker: правила VPN добавляются в начало цепочек, Docker им не мешает'
  [chk_other_vpn]='Найдены другие VPN-интерфейсы: %s — следите, чтобы подсети и порты не пересекались'
  [path_title]='Как устанавливать'
  [path_text]='Быстрая установка спросит только адрес сервера, вход в панель и HTTPS — остальное по умолчанию. Всё можно поменять и на экране сводки, и позже в панели.'
  [path_quick]='Быстрая установка (рекомендуется)' [path_full]='Все параметры'
  [quick_addr]='Адрес сервера для клиентов'
  [quick_addr_text]='Публичный IPv4 сервера или его домен (например vpn.example.com). Домен попадёт в конфигурации клиентов вместо IP, и при смене IP достаточно поправить A-запись.'
  [menu_title]='Параметры установки' [menu_text]='Выберите группу. Значения по умолчанию подходят почти всем.' [group_text]='Выберите параметр, чтобы изменить его.'
  [g_connect]='Подключение' [g_network]='Сеть' [g_panel]='Панель' [g_extra]='Дополнительно' [i_back]='← Назад'
  [i_subnet]='Подсеть VPN' [i_port]='UDP-порт VPN' [i_endpoint]='Адрес сервера для клиентов' [i_dns]='DNS для клиентов'
  [i_mode]='Режим' [i_uplink]='Внешний интерфейс' [i_mtu]='MTU туннеля' [i_panel]='Порт веб-панели'
  [i_client]='Первый клиент' [i_https]='HTTPS для панели' [i_password]='Пароль панели' [i_firewall]='Открыть порты в %s'
  [i_login]='Имя для входа в панель' [i_access]='Вход в панель' [v_pass]='пароль'
  [login_text]='Имя учётной записи администратора, которое вводится при входе в веб-панель: 2–32 символа a–z, 0–9, точка, _ и -, начинается с буквы. Позже его можно сменить в «Обслуживание → Доступ → Учётные записи».'
  [login_bad]='Имя: 2–32 символа a–z, 0–9, точка, _ и -, начинается с буквы.'
  [i_install]='▶ Дальше: сводка' [i_cancel]='Отмена'
  [subnet_text]='Подсеть, из которой клиенты получают адреса.'
  [subnet_default]='Стандартная 10.77.10.0/24' [subnet_random]='Случайная 10.x.y.0/24 (своя на каждом сервере)' [subnet_custom]='Своя…'
  [subnet_input]='Подсеть в формате CIDR, от /24 до /29, например 10.20.30.0/24'
  [port_text]='UDP-порт, на котором сервер ждёт клиентов (1–65535). Мастер предлагает случайный свободный: стандартный 51820 проще заметить и заблокировать. Его нужно открыть в файрволе провайдера.'
  [port_random]='случайный'
  [endpoint_text]='Публичный IPv4-адрес сервера. Имя сервера укажите отдельно, в поле домена: тогда в конфигурации попадёт оно, а этот адрес останется для проверки.'
  [i_domain]='Домен в конфигурациях'
  [domain_text]='Необязательно. Доменное имя сервера, например vpn.example.com: оно попадёт в конфигурации клиентов вместо IP, и при смене IP достаточно поправить A-запись. Пусто — в конфигурациях IP.'
  [domain_warn_title]='Проверьте домен'
  [dns_text]='DNS-серверы, которые получат клиенты: основной и запасной.' [dns_custom]='Свой список…' [dns_input]='IPv4-адреса DNS-серверов, до трёх через запятую'
  [mode_text]='Что пойдёт через VPN.'
  [mode_full]='VPN: весь интернет через сервер (рекомендуется)' [mode_split]='Только сеть VPN: связь между клиентами, интернет напрямую'
  [mode_full_short]='весь интернет через сервер' [mode_split_short]='только сеть VPN'
  [uplink_text]='Интерфейс, через который клиенты выходят в интернет (NAT).'
  [mtu_text]='MTU туннеля, 576–1420. 1280 подходит почти всегда.'
  [panel_text]='TCP-порт, на котором веб-панель слушает только 127.0.0.1.'
  [client_text]='Имя первого клиента: латиница, цифры, - и _. Пусто — не создавать. Его QR-код мастер покажет в конце.'
  [https_text]='Панель всегда слушает только localhost. HTTPS через Nginx можно включить и позже: sudo awg31 nginx.'
  [https_none]='Без HTTPS (доступ через SSH-туннель)' [https_self]='Nginx + самоподписанный сертификат' [https_own]='Nginx + свой сертификат (PEM)'
  [https_le]='Nginx + Let’s Encrypt (доверенный, бесплатный; нужен домен)' [https_le_short]='Let’s Encrypt'
  [https_le_host]='Домен панели. Let’s Encrypt проверит его по HTTP: домен должен указывать на этот сервер, а TCP-порт 80 — быть открыт из интернета (и у провайдера). Сертификат продлевается сам.'
  [le_ip]='Let’s Encrypt выдаёт сертификат только на домен: укажите домен, а не IP.'
  [le_port80]='TCP-порт 80 занят другой программой: Let’s Encrypt не сможет проверить домен.'
  [le_dns_title]='Проверьте домен для Let’s Encrypt'
  [i_allow]='Кому открыта панель' [allow_text]='Кто может открыть панель через Nginx. Остальные получат ошибку 403. Доступ к подпискам зависит от файрвола. Изменить список позже можно командой sudo awg31 panel-allow.'
  [allow_all]='Всем (вход по паролю)' [allow_list]='Только с этих адресов…' [allow_input]='IPv4-адреса или подсети через запятую, например 203.0.113.7, 198.51.100.0/24%s'
  [allow_yours]='. Ваш адрес сейчас: %s' [allow_bad]='Нужны IPv4-адреса или подсети (CIDR) через запятую.' [v_allow_all]='всем' [v_allow_n]='только %s'
  [i_backup]='Шифрование копий' [backup_text]='В резервной копии лежат все ключи VPN и данные администратора. Шифровать копии паролем? Пароль создаётся сам и показывается в конце установки: без него копию не восстановить на новом сервере.'
  [q_backup]='Шифровать резервные копии? В них все ключи VPN; пароль создаётся сам. [Y/n]' [sum_backup]='резервные копии: %s' [v_backup_on]='шифруются' [v_backup_off]='НЕ шифруются'
  [fin_backup_on]='Резервные копии шифруются' [fin_backup_off]='Резервные копии НЕ шифруются (включить: sudo awg31 backup-encryption on)'
  [fin_backup_failed]='Шифрование копий не включилось. Повтор: sudo awg31 backup-encryption on'
  [fin_backup_shown]='Пароль резервных копий (запишите его и храните не на этом сервере):' [fin_backup_file]='Пароль резервных копий: в файле %s (только root). Запишите его и храните не на этом сервере.'
  [i_telegram]='Telegram-бот' [tg_text]='Бот управляет клиентами и серверами из Telegram и присылает уведомления. Входящий порт ему не нужен. Можно подключить и позже: sudo awg31 telegram.'
  [tg_off]='Не подключать' [tg_on]='Подключить…'
  [tg_token]='В Telegram откройте @BotFather, отправьте /newbot и вставьте сюда токен бота (ввод скрыт).'
  [tg_bad_token]='Это не похоже на токен Telegram (123456789:AA…).' [tg_checking]='Проверяем токен в Telegram…'
  [tg_failed]='Telegram не принял токен, или api.telegram.org недоступен с этого сервера.'
  [tg_ids]='Бот @%s найден. Ваш числовой Telegram ID (несколько — через запятую). Оставьте пустым — мастер определит его сам.'
  [tg_wait]='Откройте в Telegram @%s и отправьте ему /start. Жду до двух минут…' [tg_found]='Боту написал: %s (ID %s). Это вы?'
  [tg_none]='Сообщение не пришло за две минуты. Попробуйте ещё раз или впишите ID вручную.' [tg_bad_ids]='ID: числа через запятую, не больше 10.'
  [v_tg]='@%s, администраторы %s'
  [https_host]='Домен или IPv4 для HTTPS (без схемы и порта)' [https_port]='Публичный TCP-порт HTTPS'
  [cert_ready]='Готовый сертификат: %s (ещё %s дн.)' [cert_found]='На сервере найдены готовые сертификаты: можно взять любой из них.'
  [cert_host]='Домен панели. Сертификат выдан для: %s'
  [cert_missing]='Файл сертификата или ключа не найден. Укажите полный путь.' [cert_unreadable]='Это не сертификат в формате PEM.' [cert_expired]='Сертификат истёк или истекает в течение суток.'
  [cert_key]='Ключ не подходит к этому сертификату или защищён паролем.' [cert_host_bad]='Сертификат не подходит для домена %s: браузер покажет предупреждение. Введите другой домен или выберите другой сертификат.'
  [cert_ok]='Сертификат подходит: %s, ещё %s дн.'
  [https_cert]='Путь к сертификату PEM (fullchain)' [https_key]='Путь к приватному ключу PEM'
  [pass_text]='Пароль администратора веб-панели.' [pass_gen]='Сгенерировать (покажу в конце один раз, копия — в файле для root)' [pass_own]='Задать свой…'
  [pass_input]='Пароль, не короче 12 символов' [pass_repeat]='Повторите пароль'
  [pass_short]='Пароль должен быть от 12 до 256 символов.' [pass_mismatch]='Пароли не совпадают.'
  [v_none]='нет' [v_gen]='будет создан' [v_own]='свой' [v_yes]='да' [v_no]='нет'
  [fw_text]='Включён %s. Открыть в нём %s? Без этого клиенты не подключатся (и панель не откроется по HTTPS).'
  [error_title]='Проверьте параметры'
  [cancel_text]='Выйти без установки?'
  [selinux_text]='SELinux в режиме Enforcing: Nginx нужно разрешение httpd_can_network_connect. Включить его (SELinux остаётся включённым)?'
  [firewalld_text]='Работает firewalld. Для режима «весь интернет через сервер» может понадобиться отдельная настройка его политики и NAT. Продолжить?'
  [sum_title]='Проверьте перед установкой'
  [sum_settings]='Параметры' [sum_changes]='Что изменится на сервере'
  [sum_vpn]='VPN: awg0, UDP %s, подсеть %s' [sum_addr]='Клиенты подключаются к: %s' [sum_dns]='DNS клиентов: %s'
  [sum_mode]='Режим: %s, внешний интерфейс %s, MTU %s' [sum_panel]='Панель: 127.0.0.1:%s, вход %s, пароль %s' [sum_https]='HTTPS: %s'
  [sum_client]='Первый клиент: %s'
  [sum_c_pkgs]='пакеты для сборки: dkms, заголовки ядра, компилятор, Python'
  [sum_c_module]='модуль ядра и утилиты AmneziaWG 3.1 из исходников (github.com)' [sum_c_module_ready]='модуль AmneziaWG 3.1 уже собран — только проверка'
  [sum_c_services]='службы awg-quick@awg0, awg31-panel, awg31-helper и таймеры замеров'
  [sum_c_sysctl]='пересылка IPv4 и сетевые настройки ядра (/etc/sysctl.d)'
  [sum_c_fw]='%s в %s' [sum_c_nginx]='Nginx с HTTPS на порту %s'
  [sum_c_le]='сертификат Let’s Encrypt для %s, продлевается сам' [sum_tg]='Telegram: %s' [sum_c_tg]='служба awg31-bot (Telegram-бот, только исходящие соединения)'
  [sum_c_log]='журнал установки: %s'
  [btn_install]='Установить' [btn_edit]='Изменить' [btn_ok]='ОК' [btn_cancel]='Отмена' [btn_yes]='Да' [btn_no]='Нет'
  [gauge_title]='Установка · журнал %s'
  [done_title]='Готово'
  [failed]='Установка остановилась. Последние строки журнала %s:'
  [s_prepare]='Сборка модуля AmneziaWG 3.1 (2–5 минут)'
  [s_deps]='Установка пакетов' [s_module]='Проверка модуля AmneziaWG 3.1' [s_files]='Копирование программы'
  [s_venv]='Python-окружение панели' [s_net]='Сетевые настройки ядра' [s_vpn]='Запуск VPN awg0'
  [s_user]='Пользователь и пароль панели' [s_panel]='Запуск веб-панели' [s_timers]='Службы и расписания'
  [s_nginx]='Nginx и HTTPS' [s_telegram]='Telegram-бот' [s_firewall]='Файрвол' [s_done]='Готово'
  [sb_visible]='Secure Boot включён: сборка модуля идёт без полосы прогресса — утилита mokutil может попросить придумать пароль для регистрации ключа.'
  [role_title]='Что устанавливаем' [role_text]='VPN-сервер — обычная установка. Панель управления — отдельный сервер без VPN, который показывает состояние ваших VPN-серверов на одном экране.'
  [role_server]='VPN-сервер (AmneziaWG и его панель)' [role_manager]='Панель управления несколькими серверами, без VPN'
  [sum_role]='Панель управления узлами, без VPN' [sum_c_pkgs_manager]='пакеты: Python, curl, gnupg, sudo' [sum_c_services_manager]='службы awg31-panel, awg31-helper, awg31-nodes и таймер проверок'
  [q_firewall_manager]='Включён %s. Открыть в нём порты HTTPS? [Y/n]'
  [fin_manager]='Панель управления узлами: модуль ядра и VPN не установлены'
  [fin_nodes]='Дальше: на каждом VPN-сервере версии 2.0 откройте «Обслуживание → Доступ → Панель управления», создайте ключ и добавьте его здесь. В ключе указывается постоянный IP-адрес этого сервера.'
  [fin_title]='Установка завершена'
  [fin_panel]='Панель: http://127.0.0.1:%s — открывается только с самого сервера' [fin_tunnel]='С вашего компьютера: ssh -L %s:127.0.0.1:%s root@%s, затем http://localhost:%s'
  [fin_https]='HTTPS: https://%s:%s' [fin_login]='Вход: %s'
  [fin_pass_gen]='Пароль панели (показан один раз — запишите его) для входа' [fin_pass_file]='Копия пароля: %s (только root) — удалите файл, когда запишете.'
  [fin_pass_own]='Пароль: заданный вами'
  [fin_client]='Первый клиент %s: его QR-код для приложения — в терминале после этого окна.'
  [fin_menu]='Меню на сервере: sudo awg31'
  [qr_title]='QR-код клиента %s: в приложении AmneziaVPN или AmneziaWG выберите «Добавить» → «Сканировать QR-код»'
  [qr_small]='QR-код клиента %s не поместился: ему нужно %s колонок, в окне терминала %s. Он есть в панели, на странице клиента.'
  [qr_panel]='QR-код клиента %s — в панели, на странице клиента.'
  [summary_file]='Сводка без пароля сохранена: %s'
  [q_quick]='Быстрая установка: только адрес сервера, вход в панель и HTTPS? [Y/n]'
  [q_subnet]='VPN-подсеть (CIDR, /24…/29)' [q_port]='UDP-порт AmneziaWG' [q_mtu]='MTU туннеля (576…1420)'
  [q_endpoint]='Публичный IPv4 сервера, без порта' [q_domain]='Домен для конфигураций клиентов вместо IP (необязательно; Enter — IP)'
  [q_addr]='Адрес сервера для клиентов: IPv4 или домен'
  [q_dns]='DNS клиентов (IPv4, до трёх через запятую)' [q_mode]='Режим: full — весь интернет через сервер (рекомендуется), split — только сеть VPN'
  [q_uplink]='Внешний интерфейс для выхода клиентов в интернет' [q_panel]='TCP-порт localhost для веб-панели'
  [q_client]='Имя первого клиента (skip — не создавать)' [q_login]='Имя для входа в веб-панель (a–z, 0–9, точка, _ и -, с буквы)'
  [q_random_subnet]='Случайная VPN-подсеть 10.x.y.0/24 вместо 10.77.10.0/24? [y/N]'
  [q_https]='HTTPS для панели: 0 — без Nginx, 1 — Nginx + самоподписанный сертификат, 2 — Nginx + свой сертификат PEM, 3 — Nginx + Let’s Encrypt (нужен домен и открытый порт 80)'
  [q_nginx3]='Вариант 0/1/2/3' [q_bad_choice3]='Нужно выбрать 0, 1, 2 или 3'
  [q_allow]='Кому открыть панель: all — всем, или IPv4-адреса/подсети через запятую' [q_tg]='Подключить Telegram-бота сейчас? [y/N]'
  [q_tg_token]='Токен бота от @BotFather (ввод скрыт): ' [q_tg_ids]='Ваш числовой Telegram ID (Enter — определить автоматически)'
  [q_tg_found]='Боту написал: %s (ID %s). Это вы? [y/N]'
  [q_https_host]='Домен или IPv4 для HTTPS Nginx (без схемы и порта)' [q_https_port]='Публичный HTTPS TCP-порт'
  [q_cert]='Абсолютный путь к PEM сертификату (fullchain)' [q_key]='Абсолютный путь к PEM приватному ключу'
  [q_pass]='Пароль администратора: введите свой (минимум 12 символов) или нажмите Enter — будет создан случайный.'
  [q_pass_input]='Пароль администратора веб-панели: ' [q_pass_repeat]='Повторите пароль: '
  [q_confirm]='Подтверждаете установку? [y/N]'
  [res_title]='Прерванная установка'
  [res_text]='Найдена установка, прерванная %s. Продолжить с теми же ответами? Перед продолжением будет сводка.'
  [res_text_vpn]='VPN awg0 уже создан этой установкой: его настройки не меняются, клиенты и ключи сохраняются.'
  [res_no_restart]='VPN awg0 уже создан этой установкой, поэтому начать заново нельзя. Начать с нуля (удалив VPN): bash install.sh --uninstall --purge'
  [btn_continue]='Продолжить' [btn_restart]='Начать заново' [btn_done]='Готово'
  [sum_resume]='Продолжение установки, прерванной %s' [sum_resume_vpn]='VPN awg0 уже создан — его параметры не меняются'
  [sum_dry]='Пробный запуск: ничего не будет установлено или изменено'
  [dry_done]='Пробный запуск закончен: на сервере ничего не изменено. Ответы для такой же установки без вопросов:'
  [answers_saved]='Ответы мастера (без пароля и токена): %s. Такая же установка на другом сервере: install.sh --answers %s'
  [q_resume]='Найдена установка, прерванная %s. Продолжить с теми же ответами? [Y/n]'
  [s_resume]='Продолжение установки'
  [prepare_failed]='Модуль AmneziaWG 3.1 не готов. Если Secure Boot попросил зарегистрировать ключ (MOK): перезагрузите сервер, в консоли провайдера выберите «Enroll MOK», введите придуманный пароль и запустите ту же команду установки ещё раз.'
  [q_nginx]='Вариант 0/1/2' [q_bad_choice]='Нужно выбрать 0, 1 или 2'
  [q_firewall]='Включён %s. Открыть в нём UDP-порт VPN? [Y/n]'
  [q_fix]='Исправьте параметры:' [q_continue]='Всё равно продолжить? [y/N]' [q_continue_ui]='Всё равно продолжить?'
  [q_edit]='Изменить параметры? (n — выйти без установки) [Y/n]'
  [q_cancelled]='Установка отменена'
)
declare -A T_en=(
  [backtitle]='AmneziaWG 3.1 Console — setup'
  [lang_title]='Язык / Language' [lang_text]='Language of the setup wizard'
  [welcome_title]='Welcome'
  [check_title]='Server check'
  [check_text]='The wizard installs the AmneziaWG 3.1 VPN (kernel module, no Docker) and the web panel. First, what it found on this server; nothing changes until you press Install.'
  [check_blocked]='The installation cannot go on this server: fix the items marked ✗ and run the command again.'
  [chk_os]='System: %s' [chk_arch]='CPU: %s'
  [chk_kernel_built]='Kernel %s: the AmneziaWG 3.1 module is already built' [chk_kernel_headers]='Kernel %s: headers present, the module will be built (2–5 minutes)'
  [chk_kernel_noheaders]='Kernel %s: headers will be installed, then the module is built (2–5 minutes)'
  [chk_sb_on]='Secure Boot is on: after the build the module key (MOK) must be enrolled with a reboot through the provider console'
  [chk_sb_off]='Secure Boot: off' [chk_sb_unknown]='Secure Boot: state unknown'
  [chk_mem]='Memory: %s MiB' [chk_mem_low]='Memory: %s MiB: the module build may be slow; add swap if it fails'
  [chk_disk]='Free disk space: %s GiB' [chk_disk_low]='Free disk space: %s GiB; at least 1 GiB is needed'
  [chk_github]='github.com is reachable (module and tools sources)' [chk_github_fail]='github.com is not reachable: the AmneziaWG module and tools cannot be downloaded'
  [chk_ip]='Public address: %s (interface %s)' [chk_ip_nat]='Server address %s, interface %s has the private %s: the server is behind NAT; forward the VPN UDP port to it'
  [chk_ip_none]='No public IPv4 found: enter the server address for clients yourself'
  [chk_route_none]='No default route: clients cannot reach the internet'
  [chk_fw]='Firewall %s is on: the wizard offers to open the VPN UDP port in it' [chk_fw_none]='No iptables INPUT filter detected. Check nftables and the provider firewall.'
  [fw_check]='Cannot determine the firewall reliably. Check INPUT manually.'
  [fw_review]='Port review · iptables' [fw_apply]='Apply these rules during installation and restore them at boot?'
  [fw_sub]='Allow HTTPS from all IPv4 for subscriptions? Nginx still restricts sign-in. If you choose No, subscriptions from other IPs may fail.'
  [allow_count]='Addresses and networks: %s' [allow_view]='View list' [allow_edit]='Edit'
  [allow_keys]='Scroll: ↑ ↓ PgUp PgDn' [panel_local]='Local panel address'
  [chk_docker]='Docker found: the VPN rules go first in the chains, Docker does not get in the way'
  [chk_other_vpn]='Other VPN interfaces found: %s; keep subnets and ports apart'
  [path_title]='How to install'
  [path_text]='The quick installation asks only for the server address, the panel sign-in and HTTPS; the rest takes the defaults. Everything can be changed on the summary screen and later in the panel.'
  [path_quick]='Quick installation (recommended)' [path_full]='Every setting'
  [quick_addr]='Server address for clients'
  [quick_addr_text]='The public IPv4 of the server or its domain (e.g. vpn.example.com). A domain goes into client configurations instead of the IP, so a new IP needs only a new A record.'
  [menu_title]='Installation settings' [menu_text]='Pick a group. The defaults suit most servers.' [group_text]='Pick a setting to change it.'
  [g_connect]='Connection' [g_network]='Network' [g_panel]='Panel' [g_extra]='More' [i_back]='← Back'
  [i_subnet]='VPN subnet' [i_port]='VPN UDP port' [i_endpoint]='Server address for clients' [i_dns]='DNS for clients'
  [i_mode]='Mode' [i_uplink]='Uplink interface' [i_mtu]='Tunnel MTU' [i_panel]='Web panel port'
  [i_client]='First client' [i_https]='HTTPS for the panel' [i_password]='Panel password' [i_firewall]='Open the ports in %s'
  [i_login]='Panel sign-in name' [i_access]='Panel sign-in' [v_pass]='password'
  [login_text]='The administrator account name you type when signing in to the web panel: 2–32 characters a–z, 0–9, dot, _ and -, starting with a letter. You can change it later under Maintenance → Access → Accounts.'
  [login_bad]='The name: 2–32 characters a–z, 0–9, dot, _ and -, starting with a letter.'
  [i_install]='▶ Next: summary' [i_cancel]='Cancel'
  [subnet_text]='The subnet clients get their addresses from.'
  [subnet_default]='Standard 10.77.10.0/24' [subnet_random]='Random 10.x.y.0/24 (its own on every server)' [subnet_custom]='Custom…'
  [subnet_input]='Subnet in CIDR notation, /24 to /29, e.g. 10.20.30.0/24'
  [port_text]='UDP port the server listens on (1–65535). The wizard offers a random free one: the standard 51820 is easier to spot and block. Open it in the provider firewall too.'
  [port_random]='random'
  [endpoint_text]='Public IPv4 address of the server. Put the server’s name separately, in the domain field: the configurations then get the name, and this address is kept for the check.'
  [i_domain]='Domain in configurations'
  [domain_text]='Optional. The server domain name, e.g. vpn.example.com: client configurations get it instead of the IP, so a new IP needs only a new A record. Empty: the IP.'
  [domain_warn_title]='Check the domain'
  [dns_text]='DNS servers the clients get: a primary and a spare.' [dns_custom]='Own list…' [dns_input]='IPv4 addresses of DNS servers, up to three separated by commas'
  [mode_text]='What goes through the VPN.'
  [mode_full]='VPN: all internet through the server (recommended)' [mode_split]='VPN network only: between clients, internet goes direct'
  [mode_full_short]='all internet through the server' [mode_split_short]='VPN network only'
  [uplink_text]='Interface the clients reach the internet through (NAT).'
  [mtu_text]='Tunnel MTU, 576–1420. 1280 fits nearly always.'
  [panel_text]='TCP port the web panel listens on, on 127.0.0.1 only.'
  [client_text]='Name of the first client: Latin letters, digits, - and _. Empty: none. The wizard shows its QR code at the end.'
  [https_text]='The panel always listens on localhost only. HTTPS through Nginx can also be set up later: sudo awg31 nginx.'
  [https_none]='No HTTPS (access through an SSH tunnel)' [https_self]='Nginx + self-signed certificate' [https_own]='Nginx + your certificate (PEM)'
  [https_le]='Nginx + Let’s Encrypt (trusted, free; needs a domain)' [https_le_short]='Let’s Encrypt'
  [https_le_host]='The panel domain. Let’s Encrypt checks it over HTTP: the domain must point to this server and TCP port 80 must be open from the internet (at the provider too). The certificate renews itself.'
  [le_ip]='Let’s Encrypt issues certificates for a domain only: enter a domain, not an IP.'
  [le_port80]='TCP port 80 is taken by another program: Let’s Encrypt cannot check the domain.'
  [le_dns_title]='Check the domain for Let’s Encrypt'
  [i_allow]='Who may open the panel' [allow_text]='Who may open the panel through Nginx. Others get error 403. Subscription access depends on the firewall. Change the list later with sudo awg31 panel-allow.'
  [allow_all]='Everyone (password sign-in)' [allow_list]='Only these addresses…' [allow_input]='IPv4 addresses or subnets separated by commas, e.g. 203.0.113.7, 198.51.100.0/24%s'
  [allow_yours]='. Your address now: %s' [allow_bad]='IPv4 addresses or subnets (CIDR) separated by commas are needed.' [v_allow_all]='everyone' [v_allow_n]='only %s'
  [i_backup]='Backup encryption' [backup_text]='A backup holds every VPN key and the data of the administrator. Encrypt backups with a passphrase? It is generated and shown at the end: without it a backup cannot be restored on a new server.'
  [q_backup]='Encrypt backups? They hold every VPN key; the passphrase is generated. [Y/n]' [sum_backup]='backups: %s' [v_backup_on]='encrypted' [v_backup_off]='NOT encrypted'
  [fin_backup_on]='Backups are encrypted' [fin_backup_off]='Backups are NOT encrypted (turn on: sudo awg31 backup-encryption on)'
  [fin_backup_failed]='Backup encryption was not turned on. Retry: sudo awg31 backup-encryption on'
  [fin_backup_shown]='Backup passphrase (write it down and keep it away from this server):' [fin_backup_file]='Backup passphrase: in %s (root only). Write it down and keep it away from this server.'
  [i_telegram]='Telegram bot' [tg_text]='The bot manages clients and servers from Telegram and sends notifications. It needs no inbound port. It can also be connected later: sudo awg31 telegram.'
  [tg_off]='Do not connect' [tg_on]='Connect…'
  [tg_token]='In Telegram open @BotFather, send /newbot and paste the bot token here (hidden).'
  [tg_bad_token]='This does not look like a Telegram token (123456789:AA…).' [tg_checking]='Checking the token with Telegram…'
  [tg_failed]='Telegram did not accept the token, or api.telegram.org cannot be reached from this server.'
  [tg_ids]='Bot @%s found. Your numeric Telegram ID (several separated by commas). Leave it empty and the wizard finds it.'
  [tg_wait]='Open @%s in Telegram and send it /start. Waiting up to two minutes…' [tg_found]='The bot got a message from %s (ID %s). Is this you?'
  [tg_none]='No message came within two minutes. Try again or type the ID.' [tg_bad_ids]='IDs: numbers separated by commas, 10 at most.'
  [v_tg]='@%s, administrators %s'
  [https_host]='Domain or IPv4 for HTTPS (no scheme, no port)' [https_port]='Public HTTPS TCP port'
  [cert_ready]='Certificate on this server: %s (%s days left)' [cert_found]='Certificates were found on this server: any of them can be used.'
  [cert_host]='The domain of the panel. The certificate is for: %s'
  [cert_missing]='The certificate or the key file was not found. Give the full path.' [cert_unreadable]='This is not a certificate in the PEM format.' [cert_expired]='The certificate has expired or ends within a day.'
  [cert_key]='The key does not belong to this certificate or is locked with a password.' [cert_host_bad]='The certificate is not for the domain %s: browsers will show a warning. Enter another domain or choose another certificate.'
  [cert_ok]='The certificate fits: %s, %s days left'
  [https_cert]='Path to the PEM certificate (fullchain)' [https_key]='Path to the PEM private key'
  [pass_text]='Password of the web panel administrator.' [pass_gen]='Generate (shown once at the end, a copy in a file for root)' [pass_own]='Set my own…'
  [pass_input]='Password, at least 12 characters' [pass_repeat]='Repeat the password'
  [pass_short]='The password must be 12 to 256 characters long.' [pass_mismatch]='The passwords do not match.'
  [v_none]='none' [v_gen]='generated' [v_own]='own' [v_yes]='yes' [v_no]='no'
  [fw_text]='%s is active. Open %s in it? Without that clients cannot connect (and the panel does not open over HTTPS).'
  [error_title]='Check the settings'
  [cancel_text]='Leave without installing?'
  [selinux_text]='SELinux is Enforcing: Nginx needs the httpd_can_network_connect permission. Turn it on (SELinux stays on)?'
  [firewalld_text]='firewalld is running. For “all internet through the server” its policy and NAT may need separate setup. Continue?'
  [sum_title]='Check before installing'
  [sum_settings]='Settings' [sum_changes]='What changes on the server'
  [sum_vpn]='VPN: awg0, UDP %s, subnet %s' [sum_addr]='Clients connect to: %s' [sum_dns]='Client DNS: %s'
  [sum_mode]='Mode: %s, uplink %s, MTU %s' [sum_panel]='Panel: 127.0.0.1:%s, sign-in %s, password %s' [sum_https]='HTTPS: %s'
  [sum_client]='First client: %s'
  [sum_c_pkgs]='build packages: dkms, kernel headers, compiler, Python'
  [sum_c_module]='the AmneziaWG 3.1 kernel module and tools from source (github.com)' [sum_c_module_ready]='the AmneziaWG 3.1 module is already built: checked only'
  [sum_c_services]='services awg-quick@awg0, awg31-panel, awg31-helper, sampling timers'
  [sum_c_sysctl]='IPv4 forwarding and kernel network settings (/etc/sysctl.d)'
  [sum_c_fw]='%s in %s' [sum_c_nginx]='Nginx with HTTPS on port %s'
  [sum_c_le]='a Let’s Encrypt certificate for %s, renewed by itself' [sum_tg]='Telegram: %s' [sum_c_tg]='the awg31-bot service (Telegram bot, outgoing connections only)'
  [sum_c_log]='installation log: %s'
  [btn_install]='Install' [btn_edit]='Change' [btn_ok]='OK' [btn_cancel]='Cancel' [btn_yes]='Yes' [btn_no]='No'
  [gauge_title]='Installing · log %s'
  [done_title]='Done'
  [failed]='The installation stopped. Last lines of %s:'
  [s_prepare]='Building the AmneziaWG 3.1 module (2–5 minutes)'
  [s_deps]='Installing packages' [s_module]='Checking the AmneziaWG 3.1 module' [s_files]='Copying the program'
  [s_venv]='Python environment of the panel' [s_net]='Kernel network settings' [s_vpn]='Starting the awg0 VPN'
  [s_user]='Panel user and password' [s_panel]='Starting the web panel' [s_timers]='Services and schedules'
  [s_nginx]='Nginx and HTTPS' [s_telegram]='Telegram bot' [s_firewall]='Firewall' [s_done]='Done'
  [sb_visible]='Secure Boot is on: the module build runs without the progress bar, as mokutil may ask you to make up a password for the key enrolment.'
  [role_title]='What to install' [role_text]='A VPN server is the usual installation. A management panel is a separate server without a VPN that shows the state of your VPN servers on one screen.'
  [role_server]='VPN server (AmneziaWG and its panel)' [role_manager]='Management panel for several servers, no VPN'
  [sum_role]='Management panel for nodes, no VPN' [sum_c_pkgs_manager]='packages: Python, curl, gnupg, sudo' [sum_c_services_manager]='services awg31-panel, awg31-helper, awg31-nodes and the check timer'
  [q_firewall_manager]='%s is active. Open the HTTPS ports in it? [Y/n]'
  [fin_manager]='Management panel for nodes: no kernel module and no VPN were installed'
  [fin_nodes]='Next: on every VPN server of version 2.0 open Maintenance → Access → Management panel, make a key and add it here. The key names the permanent IP address of this server.'
  [fin_title]='Installation finished'
  [fin_panel]='Panel: http://127.0.0.1:%s (from the server itself only)' [fin_tunnel]='From your computer: ssh -L %s:127.0.0.1:%s root@%s, then http://localhost:%s'
  [fin_https]='HTTPS: https://%s:%s' [fin_login]='Sign-in: %s'
  [fin_pass_gen]='Panel password (shown once: write it down) for' [fin_pass_file]='A copy of the password: %s (root only); delete the file once written down.'
  [fin_pass_own]='Password: the one you set'
  [fin_client]='First client %s: its QR code for the app follows in the terminal after this window.'
  [fin_menu]='Menu on the server: sudo awg31'
  [qr_title]='QR code of client %s: in the AmneziaVPN or AmneziaWG app choose Add → Scan QR code'
  [qr_small]='The QR code of client %s does not fit: it needs %s columns, the terminal has %s. The panel has it on the client page.'
  [qr_panel]='The QR code of client %s is in the panel, on the client page.'
  [summary_file]='Summary without the password saved: %s'
  [q_quick]='Quick installation: only the server address, the panel sign-in and HTTPS? [Y/n]'
  [q_subnet]='VPN subnet (CIDR, /24…/29)' [q_port]='AmneziaWG UDP port' [q_mtu]='Tunnel MTU (576…1420)'
  [q_endpoint]='Public IPv4 of the server, without a port' [q_domain]='Domain for client configurations instead of the IP (optional; Enter: the IP)'
  [q_addr]='Server address for clients: IPv4 or a domain'
  [q_dns]='Client DNS (IPv4, up to three separated by commas)' [q_mode]='Mode: full — all internet through the server (recommended), split — VPN network only'
  [q_uplink]='Uplink interface for clients to reach the internet' [q_panel]='Localhost TCP port of the web panel'
  [q_client]='First client name (skip: none)' [q_login]='Web panel sign-in name (a–z, 0–9, dot, _ and -, starting with a letter)'
  [q_random_subnet]='A random VPN subnet 10.x.y.0/24 instead of 10.77.10.0/24? [y/N]'
  [q_https]='HTTPS for the panel: 0 — no Nginx, 1 — Nginx + self-signed certificate, 2 — Nginx + your PEM certificate, 3 — Nginx + Let’s Encrypt (a domain and port 80 open)'
  [q_nginx3]='Option 0/1/2/3' [q_bad_choice3]='Choose 0, 1, 2 or 3'
  [q_allow]='Who may open the panel: all — everyone, or IPv4 addresses/subnets separated by commas' [q_tg]='Connect the Telegram bot now? [y/N]'
  [q_tg_token]='Bot token from @BotFather (hidden): ' [q_tg_ids]='Your numeric Telegram ID (Enter: find it automatically)'
  [q_tg_found]='The bot got a message from %s (ID %s). Is this you? [y/N]'
  [q_https_host]='Domain or IPv4 for Nginx HTTPS (no scheme, no port)' [q_https_port]='Public HTTPS TCP port'
  [q_cert]='Absolute path to the PEM certificate (fullchain)' [q_key]='Absolute path to the PEM private key'
  [q_pass]='Administrator password: type your own (12 characters or more) or press Enter for a random one.'
  [q_pass_input]='Web panel administrator password: ' [q_pass_repeat]='Repeat the password: '
  [q_confirm]='Go ahead with the installation? [y/N]'
  [res_title]='Interrupted installation'
  [res_text]='An installation interrupted %s was found. Continue with the same answers? A summary comes before anything goes on.'
  [res_text_vpn]='The awg0 VPN was already created by it: its settings stay, clients and keys are kept.'
  [res_no_restart]='The awg0 VPN was already created by this installation, so it cannot start over. To start from scratch (deleting the VPN): bash install.sh --uninstall --purge'
  [btn_continue]='Continue' [btn_restart]='Start over' [btn_done]='Done'
  [sum_resume]='Continuing the installation interrupted %s' [sum_resume_vpn]='the awg0 VPN is already created: its settings do not change'
  [sum_dry]='Dry run: nothing will be installed or changed'
  [dry_done]='Dry run finished: nothing was changed on the server. The answers for the same installation without questions:'
  [answers_saved]='Wizard answers (without the password and the token): %s. The same installation on another server: install.sh --answers %s'
  [q_resume]='An installation interrupted %s was found. Continue with the same answers? [Y/n]'
  [s_resume]='Continuing the installation'
  [prepare_failed]='The AmneziaWG 3.1 module is not ready. If Secure Boot asked to enrol the key (MOK): reboot the server, choose “Enroll MOK” in the provider console, type the password you made up and run the same installation command again.'
  [q_nginx]='Option 0/1/2' [q_bad_choice]='Choose 0, 1 or 2'
  [q_firewall]='%s is active. Open the VPN UDP port in it? [Y/n]'
  [q_fix]='Fix the settings:' [q_continue]='Continue anyway? [y/N]' [q_continue_ui]='Continue anyway?'
  [q_edit]='Change the settings? (n: leave without installing) [Y/n]'
  [q_cancelled]='Installation cancelled'
)

ui_t() {
    local key="$1"
    if [[ "$WIZ_LANG" == en ]]; then printf '%s' "${T_en[$key]:-$key}"; else printf '%s' "${T_ru[$key]:-$key}"; fi
}
# ui_f KEY ARGS...: a text with values put in.
ui_f() {
    local format; format="$(ui_t "$1")"; shift
    # shellcheck disable=SC2059
    printf "$format" "$@"
}

# ---------------------------------------------------------------- the server check (no changes)
wiz_check() { WIZ_CHECKS+=("$1|$2"); [[ "$1" != fail ]] || WIZ_BLOCKED=1; }
wiz_syscheck() {
    WIZ_CHECKS=(); WIZ_BLOCKED=0
    local kernel mem disk addr built=0 other
    wiz_check ok "$(ui_f chk_os "${AWG31_OS_PRETTY:-${AWG31_DISTRO:-Linux} ${AWG31_OS_VERSION:-}}")"
    wiz_check ok "$(ui_f chk_arch "$(uname -m)")"
    kernel="$(uname -r)"
    if [[ "${WIZ_ROLE:-server}" == manager ]]; then built=1
    elif [[ "$(cat /sys/module/amneziawg/version 2>/dev/null || :)" == 3.1.* ]] ||
       dkms status -m amneziawg -v 1.0.0 2>/dev/null | grep -F "$kernel" | grep installed >/dev/null; then
        built=1; wiz_check ok "$(ui_f chk_kernel_built "$kernel")"
    elif [[ -d "/lib/modules/$kernel/build" ]]; then wiz_check ok "$(ui_f chk_kernel_headers "$kernel")"
    else wiz_check ok "$(ui_f chk_kernel_noheaders "$kernel")"; fi
    WIZ_MODULE_BUILT=$built
    case "$([[ "${WIZ_ROLE:-server}" == manager ]] && echo none || awg31_secure_boot 2>/dev/null || echo unknown)" in
        none) WIZ_SECURE_BOOT=none ;;
        enabled) WIZ_SECURE_BOOT=enabled; wiz_check warn "$(ui_t chk_sb_on)" ;;
        disabled) WIZ_SECURE_BOOT=disabled; wiz_check ok "$(ui_t chk_sb_off)" ;;
        *) WIZ_SECURE_BOOT=unknown; wiz_check ok "$(ui_t chk_sb_unknown)" ;;
    esac
    mem="$(awk '/^MemTotal:/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)"
    if [[ "$mem" -ge 900 ]]; then wiz_check ok "$(ui_f chk_mem "$mem")"; else wiz_check warn "$(ui_f chk_mem_low "$mem")"; fi
    disk="$(df -Pk / 2>/dev/null | awk 'NR==2 {printf "%.1f", $4/1048576}')"
    if awk -v d="${disk:-0}" 'BEGIN {exit !(d >= 1)}'; then wiz_check ok "$(ui_f chk_disk "$disk")"
    else wiz_check fail "$(ui_f chk_disk_low "${disk:-0}")"; fi
    if [[ "${WIZ_ROLE:-server}" != manager ]] && { [[ "$built" == 0 ]] || ! command -v awg >/dev/null 2>&1; }; then
        if wiz_reachable https://github.com; then wiz_check ok "$(ui_t chk_github)"; else wiz_check fail "$(ui_t chk_github_fail)"; fi
    fi
    if [[ -z "${DEFAULT_UPLINK:-}" ]]; then wiz_check warn "$(ui_t chk_route_none)"
    elif [[ -z "${DEFAULT_IP:-}" ]]; then wiz_check warn "$(ui_t chk_ip_none)"
    else
        addr="$(ip -4 -o addr show dev "$DEFAULT_UPLINK" scope global 2>/dev/null | awk 'NR==1 {split($4,a,"/"); print a[1]}')"
        if [[ "${WIZ_ROLE:-server}" != manager && -n "$addr" && "$addr" != "$DEFAULT_IP" ]] && wiz_private "$addr"; then
            wiz_check warn "$(ui_f chk_ip_nat "$DEFAULT_IP" "$DEFAULT_UPLINK" "$addr")"
        else
            wiz_check ok "$(ui_f chk_ip "$DEFAULT_IP" "$DEFAULT_UPLINK")"
        fi
    fi
    if [[ "${WIZ_FIREWALL:-}" == iptables* ]]; then wiz_check ok "$WIZ_FIREWALL · INPUT $WIZ_POLICY"
    elif [[ -n "${WIZ_FIREWALL:-}" ]]; then wiz_check ok "$(ui_f chk_fw "$WIZ_FIREWALL")"
    elif [[ "${WIZ_POLICY:-}" == unknown ]]; then wiz_check warn "$(ui_t fw_check)"
    else wiz_check warn "$(ui_t chk_fw_none)"; fi
    if command -v docker >/dev/null 2>&1 || ip link show docker0 >/dev/null 2>&1; then wiz_check ok "$(ui_t chk_docker)"; fi
    other="$(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | sed 's/@.*//' | grep -E '^(wg[0-9]*|awg[0-9]+|tun[0-9]+|amn[0-9]*)$' | paste -sd, - || :)"
    if [[ -n "$other" ]]; then wiz_check warn "$(ui_f chk_other_vpn "${other//,/, }")"; fi
}
wiz_private() { python3 -c 'import ipaddress,sys; sys.exit(0 if ipaddress.ip_address(sys.argv[1]).is_private else 1)' "$1" 2>/dev/null; }
wiz_reachable() {
    if command -v curl >/dev/null 2>&1; then curl -s -o /dev/null --connect-timeout 6 --max-time 10 "$1"; return; fi
    python3 -c 'import sys,urllib.request; urllib.request.urlopen(sys.argv[1], timeout=10)' "$1" >/dev/null 2>&1
}
# The lines of the check with a mark each.
wiz_check_lines() {
    local item mark
    for item in "${WIZ_CHECKS[@]}"; do
        case "${item%%|*}" in ok) mark='✓' ;; warn) mark='⚠' ;; *) mark='✗' ;; esac
        printf '%s %s\n' "$mark" "${item#*|}"
    done
}

# A free random UDP port for the VPN, away from the common ones.
wiz_random_port() {
    local port n
    for n in $(seq 1 40); do
        port=$(( 20000 + RANDOM % 40000 ))
        ss -H -lun "sport = :$port" 2>/dev/null | grep . >/dev/null || { printf '%s\n' "$port"; return; }
    done
    printf '51820\n'
}

# DNS pairs offered by the wizard; the tag is what the list shows as chosen.
wiz_dns_tag() {
    case "$1" in
        '1.1.1.1, 1.0.0.1') echo cf ;; '8.8.8.8, 8.8.4.4') echo google ;; '9.9.9.9, 149.112.112.112') echo quad9 ;;
        '94.140.14.14, 94.140.15.15') echo adguard ;; *) echo custom ;;
    esac
}
wiz_dns_value() {
    case "$1" in
        cf) echo '1.1.1.1, 1.0.0.1' ;; google) echo '8.8.8.8, 8.8.4.4' ;; quad9) echo '9.9.9.9, 149.112.112.112' ;;
        adguard) echo '94.140.14.14, 94.140.15.15' ;;
    esac
}
wiz_is_ipv4() { [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; }
# 2.0: certificates that are already here (scripts/find-certs.py), one tab-separated line each: file, key, days, names.
wiz_certs_find() {
    [[ -z "${WIZ_CERTS_DONE:-}" ]] || return 0
    WIZ_CERTS_DONE=1 WIZ_CERTS=()
    local selinux=no
    [[ "$(getenforce 2>/dev/null || :)" != Enforcing ]] || selinux=yes
    mapfile -t WIZ_CERTS < <(AWG31_SELINUX=$selinux python3 "$DIR/scripts/find-certs.py" list 2>/dev/null || :)
}
# wiz_cert_field N FIELD: 1 file, 2 key, 3 days, 4 names.
wiz_cert_field() { cut -f"$2" <<<"${WIZ_CERTS[$1]}"; }
wiz_cert_label() {
    local names; names="$(wiz_cert_field "$1" 4)"
    if [[ ${#names} -gt 34 ]]; then names="${names:0:33}…"; fi
    ui_f cert_ready "${names// /, }" "$(wiz_cert_field "$1" 3)"
}
# The name to offer for the panel: the domain already given when the certificate covers it, else its first full name.
wiz_cert_host() {  # CERT KEY NAMES
    local name
    for name in "${NGINX_HOST:-}" "${ENDPOINT_DOMAIN:-}"; do
        if [[ -n "$name" ]] && wiz_cert_check "$1" "$2" "$name" >/dev/null; then printf '%s' "$name"; return 0; fi
    done
    for name in $3; do [[ "$name" == *'*'* ]] || { printf '%s' "$name"; return 0; }; done
    return 0
}
# Prints "days<TAB>names", or the text of what is wrong and returns 1.
wiz_cert_check() {  # CERT KEY [HOST]
    local out
    if out="$(python3 "$DIR/scripts/find-certs.py" check "$@" 2>&1)"; then printf '%s' "$out"; return 0; fi
    case "$out" in
        missing|unreadable|expired|key) ui_t "cert_$out" ;;
        host) ui_f cert_host_bad "$3" ;;
        *) printf '%s' "${out##*$'\n'}" ;;
    esac
    return 1
}
# The HTTPS choice in words; "long" adds the address and who may open the panel.
wiz_https_label() {
    local label n
    case "$NGINX_MODE" in
        none) ui_t v_none; return ;;
        letsencrypt) label="$(ui_t https_le_short)" ;;
        self-signed) label="$(ui_t https_self)" ;;
        *) label="$(ui_t https_own)" ;;
    esac
    [[ "${1:-}" == long ]] || { printf '%s' "$label"; return; }
    n="$(wiz_allow_label)"
    printf '%s · %s:%s · %s' "$label" "$NGINX_HOST" "$NGINX_HTTPS_PORT" "$n"
}
wiz_allow_label() {
    local entries=()
    if [[ -z "${NGINX_ALLOW:-}" ]]; then ui_t v_allow_all; return; fi
    IFS=, read -ra entries <<<"$NGINX_ALLOW"
    ui_f allow_count "${#entries[@]}"
}

ui_allow_view() {
    local entries=() text='' item height width n=0
    if [[ -n "${NGINX_ALLOW:-}" ]]; then
        IFS=, read -ra entries <<<"$NGINX_ALLOW"
        for item in "${entries[@]}"; do
            n=$((n + 1))
            text+="  $n    $item"$'\n'
        done
        text+=$'\n'"$(ui_t allow_keys)"
        read -r height width < <(wiz_box_size "$text" 8)
        if ! whiptail --scrolltext --title "$(wiz_allow_label)" --yes-button "$(ui_t allow_edit)" --no-button "$(ui_t i_back)" \
             --yesno "$text" "$height" "$width" 3>&1 1>&2 2>&3; then return 0; fi
    fi
    ui_allow_screen
}

# The ports the wizard opens in the active host firewall.
wiz_fw_ports() {
    local ports="UDP $PORT"
    if [[ "${WIZ_ROLE:-server}" == manager ]]; then ports="TCP $NGINX_HTTPS_PORT"
    elif [[ "$NGINX_MODE" != none ]]; then ports+=", TCP $NGINX_HTTPS_PORT"; fi
    if [[ "$NGINX_MODE" == letsencrypt && "$NGINX_HTTPS_PORT" != 80 ]]; then ports+=", TCP 80"; fi
    printf '%s' "$ports"
}
# The address the person connected from (a sensible entry for the allow list).
wiz_ssh_ip() {
    local ip="${SSH_CLIENT:-}"; ip="${ip%% *}"
    [[ -n "$ip" ]] || ip="$(who -m 2>/dev/null | sed -nE 's/.*\(([0-9]+(\.[0-9]+){3})\).*/\1/p' | head -n1)"
    wiz_is_ipv4 "$ip" && printf '%s' "$ip"
    return 0
}
wiz_valid_allow() {
    python3 - "$1" <<'PY' 2>/dev/null
import ipaddress, re, sys
items = [x for x in re.split(r'[,\s]+', sys.argv[1]) if x]
if not items: sys.exit(1)
for item in items:
    if ipaddress.ip_network(item, strict=False).version != 4: sys.exit(1)
print(','.join(items))
PY
}
wiz_valid_token() { [[ "$1" =~ ^[0-9]{5,14}:[A-Za-z0-9_-]{30,60}$ ]]; }
# The token goes to the bot helper over stdin: never on a command line.
wiz_tg_check() { printf '%s\n' "$1" | python3 "${WIZ_BOT:-$DIR/src/awg31bot.py}" check-token 2>/dev/null; }
wiz_tg_find() { printf '%s\n' "$1" | python3 "${WIZ_BOT:-$DIR/src/awg31bot.py}" find-admin 2>/dev/null; }

# The settings as lines for the summary (screens and plain questions alike).
wiz_summary_text() {
    local https pass addr
    https="$(wiz_https_label long)"
    pass="$([[ -n "${WIZ_PASSWORD:-}" ]] && ui_t v_own || ui_t v_gen)"
    addr="${ENDPOINT_DOMAIN:-$ENDPOINT}"
    if [[ "${DRY_RUN:-0}" == 1 ]]; then printf '%s\n\n' "$(ui_t sum_dry)"; fi
    if [[ "${RESUME:-0}" == 1 ]]; then
        printf '%s' "$(ui_f sum_resume "$WIZ_RESUME_WHEN")"
        if [[ "${RESUME_VPN:-0}" == 1 ]]; then printf ': %s' "$(ui_t sum_resume_vpn)"; fi
        printf '\n\n'
    fi
    printf '%s\n' "$(ui_t sum_settings)"
    if [[ "${WIZ_ROLE:-server}" == manager ]]; then printf '  • %s\n' "$(ui_t sum_role)"
    else
        printf '  • %s\n' "$(ui_f sum_vpn "$PORT" "$SUBNET")" "$(ui_f sum_addr "$addr")" "$(ui_f sum_dns "$DNS")" \
            "$(ui_f sum_mode "$([[ "$MODE" == full ]] && ui_t mode_full_short || ui_t mode_split_short)" "$UPLINK" "$MTU")" \
            "$(ui_f sum_client "${FIRST_CLIENT:-$(ui_t v_none)}")"
    fi
    printf '  • %s\n' "$(ui_f sum_panel "$PANEL_PORT" "$ADMIN_NAME" "$pass")" "$(ui_f sum_https "$https")" \
        "$(ui_f sum_tg "$([[ -n "${WIZ_TG_TOKEN:-}" ]] && ui_f v_tg "$WIZ_TG_NAME" "${WIZ_TG_ADMINS//,/, }" || ui_t v_none)")" \
        "$(ui_f sum_backup "$([[ "${WIZ_BACKUP_ENC:-no}" == yes ]] && ui_t v_backup_on || ui_t v_backup_off)")"
    printf '\n%s\n' "$(ui_t sum_changes)"
    if [[ "${WIZ_ROLE:-server}" == manager ]]; then printf '  • %s\n' "$(ui_t sum_c_pkgs_manager)" "$(ui_t sum_c_services_manager)"
    else printf '  • %s\n' "$(ui_t sum_c_pkgs)" "$([[ "${WIZ_MODULE_BUILT:-0}" == 1 ]] && ui_t sum_c_module_ready || ui_t sum_c_module)" \
        "$(ui_t sum_c_services)" "$(ui_t sum_c_sysctl)"; fi
    if [[ -n "${WIZ_FIREWALL:-}" && "${AWG31_OPEN_FIREWALL:-yes}" != no ]]; then printf '  • %s\n' "$(ui_f sum_c_fw "$(wiz_fw_ports)" "$WIZ_FIREWALL")"; fi
    if [[ "$NGINX_MODE" != none ]]; then printf '  • %s\n' "$(ui_f sum_c_nginx "$NGINX_HTTPS_PORT")"; fi
    if [[ "$NGINX_MODE" == letsencrypt ]]; then printf '  • %s\n' "$(ui_f sum_c_le "$NGINX_HOST")"; fi
    if [[ -n "${WIZ_TG_TOKEN:-}" ]]; then printf '  • %s\n' "$(ui_t sum_c_tg)"; fi
    printf '  • %s\n' "$(ui_f sum_c_log "$WIZ_LOG")"
}

# ---------------------------------------------------------------- answers (0.46)
# The answers as an AWG31_* file for `install.sh --answers`: no password, no bot token. Values that
# belong to this server (its address, interface, domain) are commented out or marked.
wiz_q() { local v="$1"; [[ "$v" != *"'"* ]] || v="${v//\'/}"; printf "'%s'" "$v"; }
wiz_answers_text() {
    local choice=0
    case "$NGINX_MODE" in self-signed) choice=1 ;; existing) choice=2 ;; letsencrypt) choice=3 ;; esac
    cat <<EOF
# AmneziaWG 3.1 Console — answers of the setup wizard ($(date -u '+%Y-%m-%d %H:%M UTC'))
# The same installation without questions: bash install.sh --answers FILE  (try first: --dry-run)
# No password and no bot token here: a password is generated (or AWG31_PASSWORD_FILE), the bot token is yours to add.
AWG31_ROLE=$(wiz_q "${WIZ_ROLE:-server}")
AWG31_LANG=$(wiz_q "$WIZ_LANG")
AWG31_SUBNET=$(wiz_q "$SUBNET")
AWG31_PORT=$(wiz_q "$PORT")
AWG31_MTU=$(wiz_q "$MTU")
AWG31_DNS=$(wiz_q "$DNS")
AWG31_MODE=$(wiz_q "$MODE")
AWG31_PANEL_PORT=$(wiz_q "$PANEL_PORT")
AWG31_FIRST_CLIENT=$(wiz_q "${FIRST_CLIENT:-skip}")
AWG31_ADMIN_NAME=$(wiz_q "$ADMIN_NAME")
AWG31_OPEN_FIREWALL=$(wiz_q "${AWG31_OPEN_FIREWALL:-yes}")
AWG31_PUBLIC_SUBSCRIPTIONS=$(wiz_q "${WIZ_PUBLIC_SUBS:-no}")
AWG31_BACKUP_ENCRYPTION=$(wiz_q "${WIZ_BACKUP_ENC:-no}")
AWG31_NGINX_CHOICE=$(wiz_q "$choice")
EOF
    echo "# This server's own values: detected on another server, or change them."
    echo "# AWG31_ENDPOINT=$(wiz_q "$ENDPOINT")"
    echo "# AWG31_UPLINK=$(wiz_q "$UPLINK")"
    if [[ -n "${ENDPOINT_DOMAIN:-}" ]]; then echo "AWG31_ENDPOINT_DOMAIN=$(wiz_q "$ENDPOINT_DOMAIN")"; fi
    if [[ "$NGINX_MODE" != none ]]; then
        echo "AWG31_NGINX_HOST=$(wiz_q "$NGINX_HOST")"
        echo "AWG31_NGINX_HTTPS_PORT=$(wiz_q "$NGINX_HTTPS_PORT")"
        if [[ -n "${NGINX_ALLOW:-}" ]]; then echo "AWG31_NGINX_ALLOW=$(wiz_q "$NGINX_ALLOW")"; fi
        if [[ "$NGINX_MODE" == existing ]]; then
            echo "AWG31_NGINX_CERT=$(wiz_q "$NGINX_CERT")"
            echo "AWG31_NGINX_KEY=$(wiz_q "$NGINX_KEY")"
        fi
    fi
    local admins="${WIZ_TG_ADMINS:-${AWG31_TELEGRAM_ADMINS:-}}"
    if [[ -n "$admins" ]]; then
        echo "# AWG31_TELEGRAM_TOKEN='...'   (add the token to connect the bot)"
        echo "AWG31_TELEGRAM_ADMINS=$(wiz_q "$admins")"
    fi
}
# The interrupted-installation state: every answer (the password and the token too), root only,
# deleted when the installation finishes. RESUME_DIR/done lists the steps that must not run twice.
RESUME_DIR="${AWG31_RESUME_DIR:-/var/lib/awg31-install}"
WIZ_RESUME_VARS=(WIZ_ROLE WIZ_LANG SUBNET PORT MTU ENDPOINT ENDPOINT_DOMAIN DNS MODE UPLINK PANEL_PORT FIRST_CLIENT ADMIN_NAME
                 NGINX_MODE NGINX_HOST NGINX_HTTPS_PORT NGINX_CERT NGINX_KEY NGINX_ALLOW NGINX_SELINUX_ACK
                 AWG31_OPEN_FIREWALL WIZ_PUBLIC_SUBS WIZ_PASSWORD WIZ_TG_TOKEN WIZ_TG_ADMINS WIZ_TG_NAME WIZ_BACKUP_ENC)
wiz_resume_save() {
    local name
    (umask 077; install -d -m 700 "$RESUME_DIR"
     { printf 'WIZ_RESUME_WHEN=%q\n' "$(date '+%Y-%m-%d %H:%M')"
       for name in "${WIZ_RESUME_VARS[@]}"; do printf '%s=%q\n' "$name" "${!name:-}"; done; } > "$RESUME_DIR/answers.sh.new"
     mv -f "$RESUME_DIR/answers.sh.new" "$RESUME_DIR/answers.sh"; : >> "$RESUME_DIR/done")
}
wiz_resume_load() {
    # Written by wiz_resume_save, root only: plain NAME=value lines, nothing else is taken.
    local line
    while IFS= read -r line; do
        [[ "$line" =~ ^(WIZ_RESUME_WHEN|WIZ_[A-Z_]+|SUBNET|PORT|MTU|ENDPOINT|ENDPOINT_DOMAIN|DNS|MODE|UPLINK|PANEL_PORT|FIRST_CLIENT|ADMIN_NAME|NGINX_[A-Z_]+|AWG31_OPEN_FIREWALL)= ]] || continue
        eval "$line"
    done < "$RESUME_DIR/answers.sh"
}
wiz_resume_found() { [[ -f "$RESUME_DIR/answers.sh" ]]; }
wiz_done() { [[ -f "$RESUME_DIR/done" ]] && grep -qx "$1" "$RESUME_DIR/done"; }
wiz_mark() { (umask 077; install -d -m 700 "$RESUME_DIR"; echo "$1" >> "$RESUME_DIR/done"); }
wiz_resume_clear() { rm -rf -- "$RESUME_DIR"; }

# ---------------------------------------------------------------- whiptail wrappers
# whiptail draws on the terminal and writes the answer to stderr: swap them.
wt() { whiptail --backtitle "$(ui_t backtitle)" --ok-button "$(ui_t btn_ok)" --cancel-button "$(ui_t btn_cancel)" "$@" 3>&1 1>&2 2>&3; }
ui_msg() { wt --title "$1" --msgbox "$2" 20 76 || :; }
ui_yesno() { whiptail --backtitle "$(ui_t backtitle)" --yes-button "$(ui_t btn_yes)" --no-button "$(ui_t btn_no)" --title "$1" --yesno "$2" 12 76 3>&1 1>&2 2>&3; }
ui_input() { wt --title "$1" --inputbox "$2" 11 76 "$3"; }
ui_password() { wt --title "$1" --passwordbox "$2" 10 76; }
# ui_choice TITLE TEXT CURRENT TAG LABEL TAG LABEL...: a radio list, CURRENT preselected.
ui_choice() {
    local title="$1" text="$2" current="$3" items=() n=0; shift 3
    while [[ $# -ge 2 ]]; do
        items+=("$1" "$2" "$([[ "$1" == "$current" ]] && echo ON || echo OFF)"); shift 2; n=$((n + 1))
    done
    wt --title "$title" --notags --radiolist "$text" $((n + 9)) 76 "$n" "${items[@]}"
}

# ---------------------------------------------------------------- the screens
ui_language() {
    local choice
    choice="$(wt --title "$(ui_t lang_title)" --notags --menu "$(ui_t lang_text)" 12 60 2 ru 'Русский' en 'English')" || exit 1
    WIZ_LANG="$choice"
}

# A VPN server or a management panel (2.0).
ui_role() {
    WIZ_ROLE="$(wt --title "$(ui_t role_title)" --notags --menu "$(ui_t role_text)" 14 76 2 server "$(ui_t role_server)" manager "$(ui_t role_manager)")" || exit 1
}

# The check: what the wizard found. ✗ stops here.
ui_syscheck() {
    local text
    local height width
    text="$(ui_t check_text)"$'\n\n'"$(wiz_check_lines)"
    [[ "$WIZ_BLOCKED" != 1 ]] || text+=$'\n\n'"$(ui_t check_blocked)"
    read -r height width < <(wiz_box_size "$text" 7)
    if [[ "$WIZ_BLOCKED" == 1 ]]; then
        wt --title "$(ui_t check_title)" --msgbox "$text" "$height" "$width" || :
        exit 1
    fi
    wt --title "$(ui_t check_title)" --msgbox "$text" "$height" "$width" || exit 1
}

# An interrupted installation: 0 = continue with its answers, 1 = start over.
ui_resume() {
    local text
    text="$(ui_f res_text "$WIZ_RESUME_WHEN")"
    if wiz_done vpn; then text+=$'\n\n'"$(ui_t res_text_vpn)"; fi
    whiptail --backtitle "$(ui_t backtitle)" --title "$(ui_t res_title)" --yes-button "$(ui_t btn_continue)" \
        --no-button "$(ui_t btn_restart)" --yesno "$text" 14 76 3>&1 1>&2 2>&3
}

# Quick or every setting. Returns "quick" or "full".
ui_path() {
    wt --title "$(ui_t path_title)" --notags --menu "$(ui_t path_text)" 14 76 2 quick "$(ui_t path_quick)" full "$(ui_t path_full)" || exit 1
}

# The address for clients: an IPv4 goes to ENDPOINT, a name to ENDPOINT_DOMAIN.
ui_address() {
    local value
    value="$(ui_input "$(ui_t quick_addr)" "$(ui_t quick_addr_text)" "${ENDPOINT_DOMAIN:-$ENDPOINT}")" || return 0
    value="${value// /}"
    if wiz_is_ipv4 "$value"; then ENDPOINT="$value"; ENDPOINT_DOMAIN=''; elif [[ -n "$value" ]]; then ENDPOINT_DOMAIN="${value,,}"; fi
}

ui_quick() {
    [[ "${WIZ_ROLE:-server}" == manager ]] || ui_address
    ui_password_screen
    ui_https_screen
}

ui_uplinks() {
    ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | sed 's/@.*//' | grep -Ev '^(lo|awg[0-9]+|wg[0-9]+|docker[0-9]*|veth.*|br-.*)$' || :
}

ui_password_screen() {
    local choice first second value
    while :; do
        value="$(ui_input "$(ui_t i_login)" "$(ui_t login_text)" "$ADMIN_NAME")" || return 0
        value="${value,,}"
        if [[ "$value" =~ ^[a-z][a-z0-9_.-]{1,31}$ ]]; then ADMIN_NAME="$value"; break; fi
        ui_msg "$(ui_t error_title)" "$(ui_t login_bad)"
    done
    choice="$(ui_choice "$(ui_t i_password)" "$(ui_t pass_text)" "$([[ -n "$WIZ_PASSWORD" ]] && echo own || echo gen)" \
              gen "$(ui_t pass_gen)" own "$(ui_t pass_own)")" || return 0
    if [[ "$choice" == gen ]]; then WIZ_PASSWORD=''; return 0; fi
    while :; do
        first="$(ui_password "$(ui_t i_password)" "$(ui_t pass_input)")" || return 0
        if [[ ${#first} -lt 12 || ${#first} -gt 256 ]]; then ui_msg "$(ui_t error_title)" "$(ui_t pass_short)"; continue; fi
        second="$(ui_password "$(ui_t i_password)" "$(ui_t pass_repeat)")" || return 0
        if [[ "$first" != "$second" ]]; then ui_msg "$(ui_t error_title)" "$(ui_t pass_mismatch)"; continue; fi
        WIZ_PASSWORD="$first"; return 0
    done
}

ui_https_screen() {
    local choice value current="$NGINX_MODE" items=() n names='' problem text
    wiz_certs_find
    text="$(ui_t https_text)"
    for n in "${!WIZ_CERTS[@]}"; do
        items+=("cert$n" "$(wiz_cert_label "$n")")
        if [[ -z "$NGINX_HOST" || "$NGINX_CERT" == "$(wiz_cert_field "$n" 1)" ]] && [[ "$current" != cert* ]]; then current="cert$n"; fi
    done
    if [[ ${#items[@]} -gt 0 ]]; then text+=$'\n'"$(ui_t cert_found)"; fi
    # A domain for clients makes Let's Encrypt the natural choice.
    [[ "$current" != none || -z "${ENDPOINT_DOMAIN:-}" ]] || current=letsencrypt
    choice="$(ui_choice "$(ui_t i_https)" "$text" "$current" "${items[@]}" \
              none "$(ui_t https_none)" letsencrypt "$(ui_t https_le)" self-signed "$(ui_t https_self)" existing "$(ui_t https_own)")" || return 0
    if [[ "$choice" == cert* ]]; then
        n="${choice#cert}"
        NGINX_MODE=existing NGINX_CERT="$(wiz_cert_field "$n" 1)" NGINX_KEY="$(wiz_cert_field "$n" 2)"; names="$(wiz_cert_field "$n" 4)"
    else NGINX_MODE="$choice"; fi
    [[ "$NGINX_MODE" == none ]] && return 0
    # An own certificate: the files first, checked at once, then a domain it is for.
    while [[ "$NGINX_MODE" == existing && -z "$names" ]]; do
        value="$(ui_input "$(ui_t i_https)" "$(ui_t https_cert)" "${NGINX_CERT:-/etc/letsencrypt/live/${NGINX_HOST:-${ENDPOINT_DOMAIN:-vpn.example.net}}/fullchain.pem}")" || { NGINX_MODE=none; return 0; }
        NGINX_CERT="$value"
        value="$(ui_input "$(ui_t i_https)" "$(ui_t https_key)" "${NGINX_KEY:-${NGINX_CERT%/*}/privkey.pem}")" || { NGINX_MODE=none; return 0; }
        NGINX_KEY="$value"
        if value="$(wiz_cert_check "$NGINX_CERT" "$NGINX_KEY")"; then names="${value#*$'\t'}"; names="${names:--}"
        else ui_msg "$(ui_t error_title)" "$value"; fi
    done
    while :; do
        if [[ "$NGINX_MODE" == letsencrypt ]]; then
            value="$(ui_input "$(ui_t i_https)" "$(ui_t https_le_host)" "${NGINX_HOST:-${ENDPOINT_DOMAIN:-}}")" || return 0
            if wiz_is_ipv4 "$value" || [[ -z "$value" ]]; then ui_msg "$(ui_t error_title)" "$(ui_t le_ip)"; continue; fi
        elif [[ "$NGINX_MODE" == existing ]]; then
            value="$(ui_input "$(ui_t i_https)" "$(ui_f cert_host "${names// /, }")" "$(wiz_cert_host "$NGINX_CERT" "$NGINX_KEY" "$names")")" || { NGINX_MODE=none; return 0; }
            value="${value// /}"
            if ! problem="$(wiz_cert_check "$NGINX_CERT" "$NGINX_KEY" "${value:--}")"; then ui_msg "$(ui_t error_title)" "$problem"; continue; fi
        else
            value="$(ui_input "$(ui_t i_https)" "$(ui_t https_host)" "${NGINX_HOST:-${ENDPOINT_DOMAIN:-$ENDPOINT}}")" || return 0
        fi
        NGINX_HOST="${value,,}"; break
    done
    value="$(ui_input "$(ui_t i_https)" "$(ui_t https_port)" "$NGINX_HTTPS_PORT")" && NGINX_HTTPS_PORT="$value"
    ui_allow_screen
}

# Who may open the panel through Nginx: everyone, or a list (the address of this SSH session offered).
ui_allow_screen() {
    local choice value yours hint=''
    choice="$(ui_choice "$(ui_t i_allow)" "$(ui_t allow_text)" "$([[ -n "${NGINX_ALLOW:-}" ]] && echo list || echo all)" \
              all "$(ui_t allow_all)" list "$(ui_t allow_list)")" || return 0
    if [[ "$choice" == all ]]; then NGINX_ALLOW=''; return 0; fi
    yours="$(wiz_ssh_ip)"
    [[ -z "$yours" ]] || hint="$(ui_f allow_yours "$yours")"
    while :; do
        value="$(ui_input "$(ui_t i_allow)" "$(ui_f allow_input "$hint")" "${NGINX_ALLOW:-$yours}")" || return 0
        if value="$(wiz_valid_allow "$value")"; then NGINX_ALLOW="$value"; return 0; fi
        ui_msg "$(ui_t error_title)" "$(ui_t allow_bad)"
    done
}

# The Telegram bot: a token checked with Telegram and the administrators' IDs, found by a /start if needed.
ui_telegram_screen() {
    local choice token name ids found
    choice="$(ui_choice "$(ui_t i_telegram)" "$(ui_t tg_text)" "$([[ -n "${WIZ_TG_TOKEN:-}" ]] && echo on || echo off)" \
              off "$(ui_t tg_off)" on "$(ui_t tg_on)")" || return 0
    if [[ "$choice" == off ]]; then WIZ_TG_TOKEN='' WIZ_TG_ADMINS='' WIZ_TG_NAME=''; return 0; fi
    while :; do
        token="$(ui_password "$(ui_t i_telegram)" "$(ui_t tg_token)")" || return 0
        token="${token// /}"
        if ! wiz_valid_token "$token"; then ui_msg "$(ui_t error_title)" "$(ui_t tg_bad_token)"; continue; fi
        whiptail --backtitle "$(ui_t backtitle)" --title "$(ui_t i_telegram)" --infobox "$(ui_t tg_checking)" 8 60 || :
        if name="$(wiz_tg_check "$token")" && [[ -n "$name" ]]; then break; fi
        ui_msg "$(ui_t error_title)" "$(ui_t tg_failed)"
    done
    while :; do
        ids="$(ui_input "$(ui_t i_telegram)" "$(ui_f tg_ids "$name")" "${WIZ_TG_ADMINS:-}")" || return 0
        ids="${ids// /}"
        if [[ -z "$ids" ]]; then
            whiptail --backtitle "$(ui_t backtitle)" --title "$(ui_t i_telegram)" --infobox "$(ui_f tg_wait "$name")" 8 70 || :
            if ! found="$(wiz_tg_find "$token")" || [[ -z "$found" ]]; then ui_msg "$(ui_t error_title)" "$(ui_t tg_none)"; continue; fi
            # Anybody can write to a bot: the owner confirms that this is their account.
            ui_yesno "$(ui_t i_telegram)" "$(ui_f tg_found "${found#*$'\t'}" "${found%%$'\t'*}")" || continue
            ids="${found%%$'\t'*}"
        fi
        if [[ "$ids" =~ ^[0-9]{3,15}(,[0-9]{3,15}){0,9}$ ]]; then break; fi
        ui_msg "$(ui_t error_title)" "$(ui_t tg_bad_ids)"
    done
    WIZ_TG_TOKEN="$token" WIZ_TG_ADMINS="$ids" WIZ_TG_NAME="$name"
}

# One setting by its tag (the items of the group menus).
ui_item() {
    local value
    case "$1" in
        subnet)
            value="$(ui_choice "$(ui_t i_subnet)" "$(ui_t subnet_text)" default \
                     default "$(ui_t subnet_default)" random "$(ui_t subnet_random)" custom "$(ui_t subnet_custom)")" || return 0
            case "$value" in
                default) SUBNET='10.77.10.0/24' ;;
                random) SUBNET="$(awg31_random_subnet)" ;;
                custom) value="$(ui_input "$(ui_t i_subnet)" "$(ui_t subnet_input)" "$SUBNET")" && SUBNET="$value" ;;
            esac ;;
        port) value="$(ui_input "$(ui_t i_port)" "$(ui_t port_text)" "$PORT")" && PORT="$value" ;;
        endpoint) value="$(ui_input "$(ui_t i_endpoint)" "$(ui_t endpoint_text)" "$ENDPOINT")" && ENDPOINT="$value" ;;
        domain) value="$(ui_input "$(ui_t i_domain)" "$(ui_t domain_text)" "$ENDPOINT_DOMAIN")" && ENDPOINT_DOMAIN="${value,,}" ;;
        dns)
            value="$(ui_choice "$(ui_t i_dns)" "$(ui_t dns_text)" "$(wiz_dns_tag "$DNS")" \
                     cf 'Cloudflare  1.1.1.1, 1.0.0.1' google 'Google  8.8.8.8, 8.8.4.4' quad9 'Quad9  9.9.9.9, 149.112.112.112' \
                     adguard 'AdGuard  94.140.14.14, 94.140.15.15' custom "$(ui_t dns_custom)")" || return 0
            if [[ "$value" == custom ]]; then value="$(ui_input "$(ui_t i_dns)" "$(ui_t dns_input)" "$DNS")" || return 0
            else value="$(wiz_dns_value "$value")"; fi
            DNS="$value" ;;
        mode) value="$(ui_choice "$(ui_t i_mode)" "$(ui_t mode_text)" "$MODE" full "$(ui_t mode_full)" split "$(ui_t mode_split)")" && MODE="$value" ;;
        uplink)
            local links=() name
            while read -r name; do [[ -n "$name" ]] && links+=("$name" "$name"); done < <(ui_uplinks)
            if [[ ${#links[@]} -gt 0 ]]; then
                value="$(ui_choice "$(ui_t i_uplink)" "$(ui_t uplink_text)" "$UPLINK" "${links[@]}")" && UPLINK="$value"
            else
                value="$(ui_input "$(ui_t i_uplink)" "$(ui_t uplink_text)" "$UPLINK")" && UPLINK="$value"
            fi ;;
        mtu) value="$(ui_input "$(ui_t i_mtu)" "$(ui_t mtu_text)" "$MTU")" && MTU="$value" ;;
        panel) value="$(ui_input "$(ui_t i_panel)" "$(ui_t panel_text)" "$PANEL_PORT")" && PANEL_PORT="$value" ;;
        client) value="$(ui_input "$(ui_t i_client)" "$(ui_t client_text)" "$FIRST_CLIENT")" && FIRST_CLIENT="$value" ;;
        https) ui_https_screen ;;
        allow) ui_allow_view ;;
        password) ui_password_screen ;;
        firewall)
            if ui_yesno "$WIZ_FIREWALL" "$(ui_f fw_text "$WIZ_FIREWALL" "$(wiz_fw_ports)")"; then AWG31_OPEN_FIREWALL=yes; else AWG31_OPEN_FIREWALL=no; fi ;;
        telegram) ui_telegram_screen ;;
        backup) if ui_yesno "$(ui_t i_backup)" "$(ui_t backup_text)"; then WIZ_BACKUP_ENC=yes; else WIZ_BACKUP_ENC=no; fi ;;
    esac
    return 0
}

# The items of one group, as menu lines.
ui_group_items() {
    local https
    https="$(wiz_https_label)"
    if [[ "$NGINX_MODE" != none ]]; then https+=" · TCP $NGINX_HTTPS_PORT"; fi
    case "$1" in
        connect) printf '%s\n' endpoint "$(ui_t i_endpoint): $ENDPOINT" domain "$(ui_t i_domain): ${ENDPOINT_DOMAIN:-$(ui_t v_none)}" \
                                port "$(ui_t i_port): $PORT" ;;
        network) printf '%s\n' subnet "$(ui_t i_subnet): $SUBNET" dns "$(ui_t i_dns): $DNS" \
                                mode "$(ui_t i_mode): $([[ "$MODE" == full ]] && ui_t mode_full_short || ui_t mode_split_short)" \
                                uplink "$(ui_t i_uplink): $UPLINK" mtu "$(ui_t i_mtu): $MTU" ;;
        panel) printf '%s\n' password "$(ui_t i_access): $ADMIN_NAME · $(ui_t v_pass) $([[ -n "$WIZ_PASSWORD" ]] && ui_t v_own || ui_t v_gen)" \
                              https "$(ui_t i_https): $https"
               if [[ "$NGINX_MODE" != none ]]; then
                   printf '%s\n' allow "$(wiz_allow_label) · $(ui_t allow_view) →"
               fi
               printf '%s\n' panel "$(ui_t panel_local): 127.0.0.1:$PANEL_PORT" ;;
        extra) [[ "${WIZ_ROLE:-server}" == manager ]] || printf '%s\n' client "$(ui_t i_client): ${FIRST_CLIENT:-$(ui_t v_none)}"
               printf '%s\n' telegram "$(ui_t i_telegram): $([[ -n "${WIZ_TG_TOKEN:-}" ]] && echo "@$WIZ_TG_NAME" || ui_t v_none)" \
                              backup "$(ui_t i_backup): $([[ "${WIZ_BACKUP_ENC:-no}" == yes ]] && ui_t v_yes || ui_t v_no)"
               if [[ -n "$WIZ_FIREWALL" ]]; then
                   printf '%s\n' firewall "$(ui_f i_firewall "$WIZ_FIREWALL"): $([[ "$AWG31_OPEN_FIREWALL" == no ]] && ui_t v_no || ui_t v_yes)"
               fi ;;
    esac
}

ui_group() {
    local group="$1" choice='' items=() rows cols width height size
    read -r rows cols < <(stty size <"$WIZ_TTY" 2>/dev/null || echo 24 80)
    width=$((cols > 102 ? 100 : cols - 2))
    height=$((rows > 20 ? 18 : rows - 2))
    ((width >= 40)) || width=76
    ((height >= 12)) || height=18
    size=$((height - 10))
    while :; do
        mapfile -t items < <(ui_group_items "$group")
        items+=(back "$(ui_t i_back)")
        choice="$(wt --title "$(ui_t "g_$group")" --default-item "${choice:-${items[0]}}" --notags --menu "$(ui_t group_text)" "$height" "$width" "$size" "${items[@]}")" || return 0
        [[ "$choice" == back ]] && return 0
        ui_item "$choice"
    done
}

# The settings in four groups. Returns once "Next: summary" passes the checks; exits on Cancel.
ui_configure() {
    local choice items https
    while :; do
        https="$(wiz_https_label)"
        items=()
        [[ "${WIZ_ROLE:-server}" == manager ]] || items=(connect "$(ui_t g_connect): ${ENDPOINT_DOMAIN:-$ENDPOINT} · UDP $PORT"
               network "$(ui_t g_network): $SUBNET · $([[ "$MODE" == full ]] && ui_t mode_full_short || ui_t mode_split_short)")
        items+=(panel "$(ui_t g_panel): $ADMIN_NAME · HTTPS $https"
               extra "$(ui_t g_extra): $(ui_t i_client) ${FIRST_CLIENT:-$(ui_t v_none)}$([[ -z "${WIZ_TG_TOKEN:-}" ]] || echo " · Telegram @$WIZ_TG_NAME")"
               install "$(ui_t i_install)" cancel "$(ui_t i_cancel)")
        choice="$(wt --title "$(ui_t menu_title)" --default-item "${choice:-install}" --notags --menu "$(ui_t menu_text)" 18 78 6 "${items[@]}")" || choice=cancel
        case "$choice" in
            connect|network|panel|extra) ui_group "$choice" ;;
            install)
                local problem
                if problem="$(wizard_check 2>&1)"; then return 0; fi
                ui_msg "$(ui_t error_title)" "$(printf '%s\n' "$problem" | grep -Ev '^Параметры проверены|installation failed at line' | tail -n 3)" ;;
            cancel|'')
                if ui_yesno "$(ui_t i_cancel)" "$(ui_t cancel_text)"; then echo "$(ui_t q_cancelled)"; exit 1; fi ;;
        esac
    done
}

# Box size for a long text: as wide as the terminal allows (up to 100), as tall as the text needs.
# Prints "HEIGHT WIDTH"; EXTRA is the room for the buttons and the frame.
wiz_box_size() {
    local text="$1" extra="$2" rows cols width height
    read -r rows cols < <(stty size <"$WIZ_TTY" 2>/dev/null || echo 24 80)
    [[ "$rows" =~ ^[0-9]+$ && "$cols" =~ ^[0-9]+$ ]] || { rows=24; cols=80; }
    width=$(( cols - 4 < 100 ? cols - 4 : 100 )); (( width >= 60 )) || width=60
    # Lines after wrapping, counted in characters (fold counts bytes, and Cyrillic takes two).
    height=$(( $(printf '%s\n' "$text" | python3 -c 'import sys,textwrap; w=int(sys.argv[1]); print(sum(max(1,len(textwrap.wrap(l,w))) for l in sys.stdin.read().splitlines()))' $((width - 4))) + extra ))
    (( height <= rows - 2 )) || height=$(( rows - 2 ))
    printf '%s %s\n' "$height" "$width"
}

# The summary: Install returns 0, Change returns 1.
ui_summary() {
    local text height width
    text="$(wiz_summary_text)"
    read -r height width < <(wiz_box_size "$text" 7)
    local yes=btn_install no=btn_edit
    if [[ "${DRY_RUN:-0}" == 1 ]]; then yes=btn_done; fi
    if [[ "${RESUME_VPN:-0}" == 1 ]]; then yes=btn_continue no=btn_cancel; fi
    whiptail --backtitle "$(ui_t backtitle)" --title "$(ui_t sum_title)" --yes-button "$(ui_t "$yes")" --no-button "$(ui_t "$no")" \
        --yesno "$text" "$height" "$width" 3>&1 1>&2 2>&3
}

# The last screen. The text (with a generated password) comes from a root-only file: never a command line.
ui_final() {
    local file="$1" height width
    read -r height width < <(wiz_box_size "$(cat "$file")" 6)
    whiptail --backtitle "$(ui_t backtitle)" --ok-button "$(ui_t btn_ok)" --title "$(ui_t fin_title)" --textbox "$file" "$height" "$width" \
        >"$WIZ_TTY" 2>&1 <"$WIZ_TTY" || :
    clear 2>/dev/null || :
}

# ---------------------------------------------------------------- progress
ui_progress_start() {
    install -d -m 700 "$(dirname "$WIZ_LOG")"
    [[ -e "$WIZ_LOG" ]] || : >"$WIZ_LOG"
    chmod 600 "$WIZ_LOG"
    WIZ_GAUGE_FIFO="$(mktemp -u /tmp/awg31-gauge.XXXXXX)"
    mkfifo -m 600 "$WIZ_GAUGE_FIFO"
    # The bar reads its updates from the FIFO and draws on the terminal we started on.
    local title
    title="$(ui_f gauge_title "$WIZ_LOG")"
    whiptail --backtitle "$(ui_t backtitle)" --title "$title" --gauge "$(ui_t "s_${1:-deps}")" 8 76 0 \
        <"$WIZ_GAUGE_FIFO" >"$WIZ_TTY" 2>&1 &
    WIZ_GAUGE_PID=$!
    exec 7>"$WIZ_GAUGE_FIFO"
    exec 5>&1 6>&2
    exec >>"$WIZ_LOG" 2>&1
}

# ui_progress PERCENT KEY: move the bar (the log gets the step too).
ui_progress() {
    local text; text="$(ui_t "s_$2")"
    echo "=== $text ==="
    if [[ -n "$WIZ_GAUGE_PID" ]]; then
        printf 'XXX\n%s\n%s\nXXX\n' "$1" "$text" >&7 2>/dev/null || :
    fi
}

ui_progress_stop() {
    [[ -n "$WIZ_GAUGE_PID" ]] || return 0
    exec 7>&- 2>/dev/null || :
    wait "$WIZ_GAUGE_PID" 2>/dev/null || :
    WIZ_GAUGE_PID=''
    rm -f -- "$WIZ_GAUGE_FIFO"
    exec 1>&5 2>&6
    clear 2>/dev/null || :
}

ui_failed() {
    ui_progress_stop
    printf '\n%s\n' "$(ui_f failed "$WIZ_LOG")" >&2
    tail -n 25 "$WIZ_LOG" >&2 || :
}
