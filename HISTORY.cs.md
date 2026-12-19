# Historie změn

## 2026.12.069

- **Vlastní zátěž jako metriky:** agent v každém cyklu posílá `agent_cpu_pct` (podíl jednoho jádra od předchozího cyklu), `agent_rss_mb` a `agent_threads`.
- **Těžké kontroly nezatěžují stroj:** ověření balíčků (`rpm -Va`, `debsums`) a sken SUID/SGID (`find /`) běží s nejnižší prioritou CPU a IO (`nice`, `ionice -c3`) a čekají, dokud je minutový load na jádro nad `intervals.load_shed_ratio` (výchozí 0,8, 0 = vypnuto). Kontrola, která čeká dlouho, přesto proběhne po `intervals.load_shed_max_defer` cyklech (výchozí 1440).
- **Jednotka systemd:** `Nice=5`, `CPUWeight=50`, `IOWeight=50` (projeví se jen na vytíženém stroji).

## 2026.12.068

- **Systemd jednotka:** filtr systémových volání `@system-service`, `ProtectHostname`, `RemoveIPC` (`systemd-analyze security` 5.9 → 4.6). Schopnosti beze změny (potřebuje je kód reakcí a SMART), automatické reakce tedy fungují jako dřív.

## 2026.12.067

- **Nová kontrola `check_web_roots` (ve výchozím stavu vypnutá)**: `security.monitor_web_roots: true` hlídá webové adresáře (`web_roots`, výchozí `/var/www`): nový nebo změněný skript (WARNING) a skript se znaky web shellu, např. `eval($_POST[..])` nebo `eval(base64_decode(..))` (CRITICAL, dokud soubor existuje). První běh je tichý základ; limit `web_root_max_files` (5000); symlinky se nesledují.

## 2026.12.066

- **`never_lock.users` přijímá zástupné znaky**, stejně jako dosud `never_lock.hosts`: `["root", "svc-*"]` chrání `svc-backup` i všechny další účty té rodiny před automatickým zamčením. Dosud se shodovala jen přesná jména, takže rodinu servisních účtů s UID od 1000 nahoru bylo nutné vypsat jednotlivě. Prosté jméno se dál shoduje jen samo se sebou. README: `agent_version` ve hlášení je verze z balíčku, ne git SHA (a ukázky to ukazují).

## 2026.12.065

- Oprava 064: na Debianu a Ubuntu resident démon `unattended-upgrade` způsoboval, že každý ruční restart vypadal jako aktualizace balíčku. Počítá se jen běžící dpkg, apt, rpm, dnf, yum nebo zypper (zjištěno ručním zastavením agenta na živém stroji).

## 2026.12.064

- **Restart agenta se hlásí.** Při zastavení agent zjistí proč: vypíná se stroj (tiše), běží správce balíčků (po startu INFO: *restartován aktualizací balíčku*, stará a nová verze), nebo ani jedno (WARNING na den: *ručně zastaven a znovu spuštěn*, s tím, kdo byl v tu chvíli přihlášen). Důvod jde i na server s oznámením o zastavení, takže nález o offline říká, co se stalo. Záznam běhu (`agent_run.json`) si pamatuje důvod a verzi. Agenti před 064 ho nezapisují, takže první aktualizace na 064 zůstane tichá.

## 2026.12.063

- **Kontrola aktualizací na RHEL už nezpomaluje každý cyklus.** `dnf check-update` a `dnf updateinfo` (tři volání po 120 s) se opakovaly v každém cyklu, když byl repozitář nedostupný nebo pomalý, takže na takovém login uzlu jeden běh trval přes dvě minuty, jistič na hodinu pozastavil `check_security_metrics` a znovu a znovu hlásil `agent_check_breaker`. Nově sdílejí tři volání jeden rozpočet 100 s a po vypršení nebo selhání dnf se další pokus odloží o 4 hodiny (mezitím se ukazuje poslední známý výsledek; úspěch odložení zruší).

## 2026.12.062

- `checks/security.py` (2 129 řádků) a `checks/response.py` (979) jsou rozdělené podle témat do modulů `security_*.py` a `response_*.py`; kontroly, jejich pořadí, texty i chování zůstaly (seznam registrovaných kontrol a metody agenta jsou před i po totožné).
- README přepsané podle kódu: instalace jen balíčkem, katalog všech 58 registrovaných kontrol (test selže, když nějaká chybí), skutečná jednotka.
- Odstraněno: starý interaktivní instalátor `sentinel_agent_init.py` (nikdy nebyl v balíčku) a jeho testy, drop-in watchdogu pro takové instalace a zbloudilý `resume.sh`.
- Redakce: vzor přiřazení se přeskočí, když není přítomno žádné klíčové slovo (dlouhé vstupy byly pomalé).

## 2026.12.061

- Hlasič postavený na kódu agenta (Overwatch) nyní jedním OK zavře zastaralé varování o jednotce agenta. Varování vzniklo dřív, než byl rozpoznán jako hlasič, a zůstávalo otevřené navždy, protože kontrola nevracela nic místo OK.

## 2026.12.060

- Změněná konfigurace agenta se hlásí jednu hodinu (dřív 24 hodin) a pak se nález sám zavře. Celodenní varování znovu otevíralo to, co člověk právě zavřel, a změna bývá dílem nasazovacího nástroje. Změna, kterou nikdo nečekal, se hlásí dál, hned jak se objeví.

## 2026.12.059

- `checks.security.critical_files_ignore` (vzory glob): cesty, které něco jiného pořád vytváří a odstraňuje, se už nehlásí jako změna hlídaných souborů; zbytek adresáře se hlídá dál.

## 2026.12.058

- **Bezpečnostní postoj pro Security Center ve Sentinelu** (`checks.posture`, ve výchozím stavu zapnuto, jen čtení): operační systém a konec jeho podpory, jádro, čekající restart, firewall, fail2ban, efektivní nastavení SSH (`sshd -T`) a jména účtů s prázdným heslem nebo s UID 0 kromě roota (nikdy heslo ani hash). Posílá se při změně a jednou denně, jinak otisk; nezakládá žádný nález.

## 2026.12.057

- **Oprava: kontrola paměti od 2026.12.054 neběžela.** Pomocná funkce pro swap převzala registraci `check_memory_usage`, takže se RAM a swap nehlídaly a pomocná funkce selhávala v každém cyklu. Nový test hlídá, že je zaregistrovaná každá kontrola a žádná pomocná funkce.

## 2026.12.056

- **Blokování zdrojů hrubé síly** (playbook `auth_failures_ban`, vypnuto, dokud se nenastaví, nejdřív `dry_run`): adresa s `threshold` neúspěšnými přihlášeními (výchozí 100) v okně se zabanuje do fail2ban jailů. Vlastní adresy, brána, DNS, server Sentinelu a chráněné sítě se nikdy neblokují. Nepotřebuje `never_lock.users`. **Kritický** nález `agent_security_auth_ban` jmenuje zdroje zablokované za posledních 24 hodin; server ho nikdy sám nezavře.

## 2026.12.055

- **Seznam balíčků pro okno zranitelností ve Sentinelu** (`checks.inventory.enabled`, ve výchozím stavu vypnuto). Agent jen vypíše, co je nainstalováno (rpm a dpkg, u Debianu a Ubuntu i zdrojový balíček) a pošle seznam, když se změnil, po startu a jednou denně, jinak jen otisk. Na stroji nic nemění a nezakládá žádný nález.

## 2026.12.054

- **Oprava: falešný poplach kontroly vlastní jednotky.** Zastavená jednotka (jednotka agenta na hostu s Overwatch je nainstalovaná, ale zakázaná, hodnota watchdogu je `infinity`) se už nehodnotí a reportér postavený na kódu agenta (`kind`, třeba Overwatch) jednotku agenta nekontroluje vůbec.
- **Plný swap je nález, jen když na tom záleží:** když je dostupných méně než 20 % paměti, nebo se stránky právě teď přesouvají do swapu a zpět rychleji než 100 za sekundu (`checks.memory.swap_low_memory_percent`, `swap_active_pages_per_sec`). Nečinné stránky klidného démona mohou zaplnit swap stroje s množstvím volné paměti; to vyvolalo kritický nález pro nic.

## 2026.12.053

Zpevnění agenta (vše zapnuté, kromě uvedeného, vše jen čtení; nastavení v `checks.agent_protect`, viz dokumentační stránka agenta).

- **Zásahy proti agentovi:** hlásí jiný proces připojený přes `ptrace`, spustitelný kód namapovaný do agenta z `/tmp`, `/dev/shm`, domovského adresáře, memfd nebo ze smazaného nesystémového souboru a `LD_PRELOAD`. Zůstávají CRITICAL.
- **Logy a logování:** hlásí `wtmp`, `btmp`, `lastlog` a logy auth/secure/audit zkrácené nebo smazané na místě (logrotate se pozná) a logovací službu (journald, rsyslog, syslog-ng, auditd), která běžela a je zastavená nebo zakázaná.
- **Čtení tokenu:** s hlídáním souboru konfigurace v auditd (`-k sentinel_agent_cfg`) agent hlásí čtení jinými programy než jím samým a jeho potomky. Bez pravidla mlčí.
- **Širší hlídání kritických souborů:** `group`, `gshadow`, `sudoers.d`, `sshd_config(.d)`, `pam.d`, `security`, `login.defs`, `nsswitch.conf`, `profile(.d)`, `environment`, `ld.so.preload` a `ld.so.conf*`, místní jednotky systemd a konfigurace journald/rsyslog/auditd. Nový soubor v hlídaném adresáři je změna; vzor přidaný touto aktualizací se jednou beze hlášení vezme za základ. Upravuje to `critical_files_extended: false` a `extra_critical_files`.
- **Záznam reakcí odolný proti úpravě** (`reactions.log`, hash řetěz; hodinové hlášení nese hash konce, takže server drží otisk). Přerušený řetěz je CRITICAL.
- **Ban se nikdy nedotkne výchozí brány, serverů DNS ani serveru Sentinel.**
- **Jistič kontrol:** každá kontrola běží zvlášť; ta, která třikrát po sobě selže nebo je příliš pomalá, se na hodinu pozastaví a ohlásí se. Dřív výjimka v jedné kontrole ukončila celý cyklus včetně heartbeatu.
- Redakce: vzor pro přiřazení byl kvadratický na dlouhých řetězcích podobných identifikátoru (5000 znaků trvalo 4 sekundy); opraveno, plus pevný strop vstupu. Tři parsery, které mohly na nepřátelském vstupu vyhodit výjimku (auditní záznam, kruhový odkaz YAML v konfiguraci, nekonečné číslo v nastavení jističe), už nemohou. Nalezeno novými fuzz testy všech parserů.

## 2026.12.052

- **Oprava opravy.** 2026.12.051 používala `-E -s`, ale na RHEL `-s` zahazuje i `/usr/local/lib*/site-packages` (RHEL to bere jako uživatelský site), takže stroj s pyyaml nainstalovaným tam přes pip pořád nenastartoval. Jednotka teď používá jen `-E` (ověřeno přímo na takovém stroji: je to jediný přepínač, který tento adresář ponechá). **051 přeskočte; 048 až 051 jsou na takových strojích postižené.**

## 2026.12.051

- **Oprava: agent nenastartoval na strojích, kde je pyyaml v `/usr/local`.** Verze 2026.12.048 až 050 spouštěly Python s `-I`, které na RHEL zahazuje i `/usr/local/lib*/site-packages`; stroj s pyyaml nainstalovaným tam přes pip skončil ve smyčce restartů („Missing critical dependency 'pyyaml'“). Jednotka teď používá `-E -s` (pořád bez `PYTHONPATH` a uživatelských balíčků, k čemu izolace byla). **Pokud jste na stroji nainstalovali 048–050, aktualizujte na tuto verzi.**
- Redakce tajemství podle TVARU hodnoty: další poskytovatelé (Hugging Face, SendGrid, Stripe, klíče Azure, tokeny Docker/PyPI/Grafana), bloky privátních klíčů PGP, useknutý blok klíče (důkazy se zkracují, konec často chybí) a opatrná entropická vrstva pro dlouhé smíšené tokeny, které nejsou kontrolní součty, otisky, UUID ani cesty.

## 2026.12.050

- **Reakce mohou čekat na správce.** S `response.approval.mode: require` (výchozí `auto`, nic se nemění) se reakce v režimu `execute` (ukončení AI procesů, ban adres, zámek shellu) nespustí hned: plán odejde do Sentinelu jako návrh a spustí se až po schválení správcem, přes všechny obvyklé kontroly. `immediate_triggers` vyjmenuje jisté detekce, které nečekají; zamítnutý plán se po dobu `max_age_hours` nenavrhuje znovu; starší schválení se nespustí. Bez serveru, který schvalování umí, se nespustí nic.
- Systémové obrazy jen pro čtení (composefs, squashfs, erofs) se už nehlásí jako plné ani read-only, takže ostree systém (Bazzite, Silverblue) nepotřebuje zvláštní konfiguraci. `checks.storage.include_image_filesystems: true` je vrátí.

## 2026.12.049

Protokol mezi agentem a serverem (vše vyžaduje odpovídající Sentinel 2026.12.119; proti staršímu Sentinelu agent funguje jako dřív).

- **Podepsané požadavky.** Každé hlášení nese `X-Sentinel-Signature`: HMAC-SHA256 přesných odeslaných bajtů, cesty, časové značky a jednorázového nonce, klíčem je token agenta. Server odmítne změněný, starý i zopakovaný požadavek. `sentinel_api.sign_requests`: `auto` (výchozí: podpis i bearer token), `only` (token po síti vůbec nejde, nastavte až když je server na 119 nebo novější) nebo `off`.
- **Připnutí certifikátu.** `sentinel_api.server_cert_sha256` (SHA-256 certifikátu serveru): agent mluví jen se serverem, který ho předloží, ať jiný certifikát podepsala kterákoli CA. Hodnota, která není otisk, zastaví start místo tichého vypnutí připnutí.
- **Rotace tokenu.** Server, který je k tomu nastavený, vydá nový token; agent ho uloží a starý platí ještě hodinu. Rotují se jen agenti, kteří tuto schopnost hlásí.
- **Pozastavení ze serveru.** Odpověď může nést `pause_reactions`: agent dál plánuje a hlásí, ale nic nespouští, dokud se přepínač nevypne.
- **Ztracené události se hlásí.** Když offline buffer při výpadku přeteče, agent po obnovení spojení řekne, kolik událostí zahodil (`agent_event_loss`, na den).
- Každé hlášení oznamuje, co agent umí (`capabilities`), takže server použije funkci jen u agenta, který jí rozumí.

## 2026.12.048

- **Holé HTTP se odmítá.** `sentinel_api.url` s `http://` k jinému stroji dřív jen varoval, zatímco token putoval nešifrovaně. Nově agent nenastartuje (kód 78, který jednotka nerestartuje ve smyčce), pokud není nastaveno `sentinel_api.allow_insecure_http: true`; `http://127.0.0.1` zůstává v pořádku. **Poznámka k aktualizaci:** před nasazením ověřte, že žádný agent nemá holou `http://` adresu vzdáleného serveru.
- **Agent hlídá sám sebe** (jednou za hodinu, jen čtení, vše zapnuté; `checks.agent_protect.integrity/config/unit/restart`): soubory vlastního balíčku proti `rpm -V` / `dpkg --verify` (změna je CRITICAL), konfiguraci (změny se hlásí názvem klíče, nikdy hodnotou; oprávnění širší než 0640), jednotku systemd (`RefuseManualStop`, watchdog, neočekávané drop-iny; `allowed_dropins` vyjmenuje očekávané) a to, zda předchozí běh skončil nečistě.
- **Užší jednotka.** Python běží izolovaně (`-I -u`; agent si sám přidá svůj adresář do `sys.path`), odebírají se capabilities, které agent nepoužívá (setuid, chown, mount, nahrávání modulů, nastavení času, …), povolují se jen sockety UNIX/IPv4/IPv6/netlink, žádné nové jmenné prostory a core dumpy a omezuje se paměť, CPU a počet úloh (1 GB, jedno jádro, 512).

## 2026.12.047

- Jednotka v balíčku má lehký sandbox: NoNewPrivileges, ochrana jaderných modulů, parametrů jádra, cgroup a hodin, zákaz SUID a realtime. Souborový systém zůstává záměrně zapisovatelný (agent kontroluje `/tmp` a mění firewall). Chování se nemění.

## 2026.12.046

- Čekající bezpečnostní aktualizace se už nesnižují na INFO. Aktualizace s advisory Critical (typicky jádro) jde jako WARNING se závažností high, Important jako WARNING; INFO zůstávají jen nízké advisory a dlouhý seznam běžných aktualizací. CRITICAL zůstává vyhrazené pro známky útoku.

## 2026.12.045

- Kód, komentáře, hlášky v logu a testy v angličtině (včetně identifikátorů). Klíče configu, pole payloadu, klíče nálezů ani formát stavového souboru se nemění; stávající stavový soubor se načte jako dřív.
- Několik částí zpráv je nově anglicky: poznámky k adrese `(no PTR)` a `PTR mismatch`, nález VPN `(process, user=…, from …)` a označení tunelů, `(unknown tool)` v hlášení AI sezení a soubory zapisované automatickou reakcí (přípona zálohy `.before-lock-`, skript pro vrácení `unlock-<účet>-*.sh`, značka zámku). Sentinel nálezy v UI zobrazuje v jazyce uživatele.
- `sentinel_agent_init.py` bez `--lang` volí jazyk otázek podle `$LANG`.
- SECURITY.md přepsán do angličtiny a srovnán s aktuálními kontrolami a modelem závažnosti.
