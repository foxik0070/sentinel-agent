# Historie změn

## 2027.01.004

### Nové kontroly

- `/etc/hosts`, `fstab`, `shells`, `hosts.allow` a `hosts.deny` patří mezi hlídané soubory.
- Nová výchozí brána IPv6 a u systemd-resolved nový nadřazený resolver jsou změnou síťového nastavení.
- Chyby souborového systému zapsané ext4 (ve výchozím stavu zapnuto), ZFS pooly a počítadla zařízení btrfs (se
  `storage.monitor_raid`), přibývající chyby síťových rozhraní (ve výchozím stavu zapnuto), poslední self-test disku.
- Zahlcení (PSI) jako metriky s volitelnými mezemi `system.pressure_warn_percent`; timery systemd, které přestaly
  běžet (`system.timers`); certifikát, který předkládá místní služba (`security.ssl_ports`).
- Nastavení jádra, která dávají práva roota (`core_pattern`, `modprobe`, znovu povolené neprivilegované BPF), program
  na portu 22, 80 nebo 443, který ho dřív neobsluhoval, změna adresy serveru nebo schvalovacího klíče (po otiscích).
- Webové kořeny sledují i `.htaccess`, `.user.ini`, `.py`, `.pl` a `.sh`.

### Opravy

- Root pomocník, který prochází mnoho souborů (hledání SUID/SGID), už neskončí kvůli nedostatku paměti: do jeho
  128 MB se počítala i mezipaměť souborů v jádře. Nad 96 MB ji teď jádro uvolňuje už během procházení (`MemoryHigh`,
  systémy s cgroup v2); samotný limit se nemění.
- Proxmox: audit pravidla po zrušeném kontejneru už nehlásí čtení jeho návnady. Takové pravidlo platí podle inode,
  takže zasáhne nesouvisející soubor, který číslo dostal později.
- Bezpečnostní aktualizace Debianu se poznávají podle zdroje, ne podle slova „security“ kdekoli v řádku.
- Relace roota podle přesného jména účtu; PTR jména adres IPv6 se ověřují proti záznamům AAAA.
- Resync RAID jen z řádku průběhu, verdikt SMART jen z řádku výsledku, neodpovídající disk už neukončí metriky
  ostatních, nález UPS se nemění s nabitím.
- Primární IP adresa přežije restart. Neexistující služba v `checks.services` je WARNING. Položka seznamu bez jména,
  cesty nebo URL se přeskočí sama a nahlásí se.
- Intervaly mají meze; neodpovídající test DNS už nezdrží cyklus; CPU uživatelů na uzlu clusteru se počítá za dobu od
  minulého běhu; selhávající kontrola aktualizací se zapíše do logu a do pokrytí.
- Zkrácený log omlouvá jen rotace toho souboru; za správce balíčků se počítá jen proces roota.
- Dočasný program se spojením ven je jeden nález.
- Kopie, kterou runc spouští z paměti před vstupem do kontejneru, se už nehlásí jako spustitelný soubor bez souboru.
  Jméno nic nedokazuje: kopie musí být bajt po bajtu nainstalovaný runc patřící rootovi; všechno ostatní se hlásí dál.
- Později přidané typy souborů ve web rootu mají vlastní limit, takže z prohlížených nevytlačí skripty. Socket, který
  drží systemd pro jednotku, není cizí program na standardním portu; vypnuté zavádění modulů (`modprobe=/bin/false`)
  není nález; časovače v kontejneru se měří hodinami systemd.

### Změny

- Bezpečnostní kontroly pozastavené jističem se vrátí za 10 minut (`pause_security_min`) a pozastavené kontroly jsou
  uvedeny v pokrytí. `reactions.log` se rotuje po 5 MB se zachovaným řetězem a čte se po řádcích.
- Verdikty skenu webových skriptů přežijí restart; skript se čte znovu i při změně samotného času změny metadat.
- Conntrack má hysterezi a nastavitelné meze, ventilátory lze ignorovat (`hardware.ignore_fans`), nálezy teploty a
  paměti uvádějí práh a jeho nastavení.
- Méně procesů: na novější jádro se rpm ptá jen po změně balíčků, logovací služby jedním voláním, neúspěšné překlady
  adres se pamatují deset minut (cache jmen je omezená).
- `--check-config` kontroluje rozsahy, `--doctor` říká, co se v kontejneru nebo VM nekontroluje, `--issues` přidává
  radu a nastavení. Odložené nálezy nesou čas vzniku.

## 2027.01.003

### Opravy

- Uživatelské jednotky systemd: jednotka nad 64 KiB se porovnává velikostí a časem změny a nečte se, takže účet nemůže
  donutit každou kontrolu číst gigabajty. Když je jednotek víc, než se hlídá (100 na účet, 1000 celkem, nově dělených
  rovnoměrně), nález vyjmenuje domovy, které se nehlídají celé.
- Nový soubor repozitáře balíčků přejmenovaný mezi kontrolami se nahlásí hned a nečeká pod každým novým názvem znovu.

## 2027.01.002

### Opravy

- Nový soubor v adresáři repozitářů balíčků (`/etc/yum.repos.d`, `/etc/apt/sources.list.d`) se hlásí, až když tam je i při
  další kontrole, s časem, lidmi a přihlášeními z chvíle, kdy byl poprvé vidět. Běh správy konfigurace, který soubor
  repozitáře nakopíruje a za minutu smaže, ho už nehlásí každou hodinu. Změny existujících souborů a nové soubory na
  jiných hlídaných místech se hlásí hned jako dřív.

## 2027.01.001

### Opravy

- Na Debianu 13, kde `who` píše `sshd pts/3`, se upozornění o zastaveném AI nástroji zase dostane na terminál uživatele
  a zpráva o tom, kdo zastavil agenta, uvádí správný terminál.
- Hostitel Proxmoxu už nehlásí čtení návnady kontejneru, když je auditní záznam otevřením, které vytvořilo nový soubor:
  pravidlo auditu po zrušeném kontejneru sedělo na soubory nového kontejneru se stejnými čísly inode.
- Nález o změně hlídaného souboru uvádí SSH klíč a osobu i tehdy, když je přihlášení starší než 15 minut: u každé SSH
  relace otevřené v době změny způsob přihlášení, otisk klíče, komentář tohoto klíče z `authorized_keys` účtu a čas
  přihlášení, nebo že přihlášení v logu není.
- Kontejner už nehlásí ventilátory, UPS, chyby paměti ECC, stav „tainted“ ani CVE jádra svého hostitele; otevřené
  nálezy se uzavřou.
- Při nedostupném serveru se neztratí nic z front: metriky, AI relace, posture, údaje o uzlu a balíčky čekají na
  doručení a úplný seznam balíčků či posture se počítá za odeslaný až po potvrzení.
- Stárnutí AI relace už není nové hlášení.
- Události přečtené z journalu se přečtou znovu, když je agent zastaven dřív, než je uložil.
- Zálohovací repozitář, který agent nesmí číst, přečte root pomocník, jinak se hlásí „nelze zkontrolovat“ místo
  „no backup run found“.
- Výstup příkazu uříznutý root pomocníkem se neporovnává s výchozím stavem; z `dmesg` zůstává nejnovější část.
- Selhání `systemctl list-units` už neuzavře nález o selhaných jednotkách.
- Vypnutá kontrola uzavře své nálezy i u podezřelé aktivity, sebeobrany agenta a blokací přihlášení.

### Bezpečnost

- Vedle SUID souborů se hlídají capabilities souborů (`setcap`).
- Nově se hlídají uživatelské systemd jednotky, lingering, `/etc/systemd/user`, `/usr/local/lib/systemd`, repozitáře
  a nastavení apt a yum, `modprobe.d`, `modules-load.d`, pravidla polkit, skripty NetworkManager dispatcher,
  `update-motd.d`, `bashrc` a zsh a soubory a příkaz s klíči podle nastavení `sshd`.

## 2026.12.133

### Opravy

- Kontejner už nehlásí teplotu ani stav napájení stroje, na kterém běží: jeden přehřátý stroj vyvolal stejný nález za
  každý kontejner. Hlásí ho jen fyzický nebo virtuální stroj; nálezy už otevřené v kontejnerech se uzavřou. U virtuálních
  strojů se nic nemění.

## 2026.12.132

### Vylepšení

- Méně CPU pro root pomocníka, který se spouští znovu pro každé spojení: balíček přeloží moduly agenta při instalaci
  a nedělá to znovu každý start. Co se kontroluje, jak často a s jakými právy, se nemění.

## 2026.12.131

### Opravy

- RHEL: repozitář s podepsanými metadaty se už nehlásí jako `signature not verified` jen proto, že v mezipaměti dnf
  roota k němu klíč není. Klíč se vezme ze souboru v `/etc/pki/rpm-gpg`, který repozitář uvádí v `gpgkey=`, pokud do
  něj může zapsat jen root. Chybějící nebo špatný podpis se hlásí dál.

## 2026.12.130

### Dokumentace

- Referenční popis, bezpečnostní poznámky a odemykání odpovídají vydaným kontrolám, závažnostem a hlídaným souborům.

## 2026.12.129

### Bezpečnost

- Nově se hlídají: drop-iny systemd, jednotky `.path` a `.socket`, `/etc/rc.local`, pravidla udev, startovací soubory bashe
  roota a systému a klíče SSH místních účtů s domovem mimo `/home`. Současný stav se vezme jako základ.
- Nový nebo změněný skript ve webovém adresáři je změna hlídaných souborů, kterou zavírá jen člověk (dřív se sám zavřel
  po minutě).
- Vyprázdněný firewall, směrovací tabulka nebo soubor resolveru se ohlásí.
- Co reakce `lock_shell` nezastaví, je popsáno v UNLOCK.md.

### Opravy

- Debian a Ubuntu: čekající aktualizace jádra (nový balíček) se hlásila jako „vše aktuální“.
- Nesestavené pole RAID se hlásilo jako zdravé; vadný člen pole se ohlásí.
- Změna firewallu, tras nebo DNS už nezůstává otevřená navždy: ukazuje se jeden den.
- Vypnutá kontrola už nenechává nález viset (síťová konfigurace, kontejnery, zálohy, webové adresáře, neúspěšná
  přihlášení, aktualizace a další).
- Spojení na AI API se nikdy nenašla; v soupisu chyběly podržené balíčky; čte se opotřebení SSD dalších výrobců; ohlásí se
  chybějící program rpm balíčku; na jádrech Debianu a Ubuntu už není trvalý nález o CVE; „restart není potřeba“ se neříká
  tam, kde se to neví; doplněné systémy v tabulce konce podpory.

## 2026.12.128

### Vylepšení

- `--issues` řadí od nejzávažnějších a ukáže, od kdy nález trvá, `--json` pro skripty; bez práva číst stav poradí sudo místo
  tracebacku.
- Nové `--version` a `--list-checks` (zapnuté, bez programu, pozastavené).
- `--test` posílá varování místo kritického nálezu, umí `--no-wait`, funguje bez terminálu a řekne, když se nic nedoručilo.
- Teplota CPU se čte z čidla procesoru; `checks.temperature.sensor` určí jiné. Kde se dřív četlo jiné čidlo, může se hodnota
  lišit.
- Na služby se ptá jedním voláním `systemctl`; služba, která neodpoví, už neshodí celou kontrolu.
- Root pomocník bere méně CPU: na všechny otázky jednoho kola kontrol odpoví jeden proces přes jedno spojení, místo
  nového procesu pro každou. Na co se lze ptát a sandbox se nemění.

### Opravy

- Softwarový RAID s `_` v názvu se hlásil jako degradovaný; zdraví SMART vynechávalo disky od `sdaa`.

## 2026.12.127

### Bezpečnost

- `--dry-run` opravdu nic nemění: neprovede žádnou reakci, neposune kurzory journalu, seznam blokací ani baseline.
- Agent bez roota kontroluje práva kontejnerů a sbírá důkazy k nálezu (změněné klíče, crontab) přes root pomocníka. Dřív
  kontrola kontejnerů nic nenašla a důkazy byly prázdné. Když kontejnery nejde přečíst, řekne to nález.
- Spojení se serverem bez ověření (`verify_tls: false`, `allow_insecure_http`) je nález (INFO).
- Nečitelný stavový soubor je nález: agent začal s novými baseline. Stav se ukládá na disk s `fsync`.
- Bez roota se needrestart a nečitelné soubory balíčků hlásí jako nezkontrolované, ne jako v pořádku.
- Hodinový limit reakcí platí i pro souběžná volání a poškozené počitadlo ho už nevynuluje. Poškozené počitadlo blokací se
  nahradí, místo aby se navždy odmítaly všechny blokace.

### Opravy

- Chybná konfigurace při znovunačtení (SIGHUP) už agenta neukončí: zůstane stará.
- Nálezy o zabití procesu pro nedostatek paměti (OOM), změně primární adresy a konfliktu mDNS zůstávají otevřené den, místo
  aby je zavřel hned další cyklus.
- Kontroly HTTP, pingu a propustnosti už nehlásí změnu v každém cyklu kvůli naměřenému číslu.
- Kontrola firewallu už nehlásí čítače paketů, sety plněné za běhu ani řetězce fail2ban.
- `CRIT` v závažnostech tras, DNS a VPN se rozpozná.
- Kontrola HTTP může očekávat přesměrování nebo chybový stav.
- Samotná běžící časová služba se už nepovažuje za synchronizovaný čas.
- Baseline naslouchajících portů a webových skriptů přežije restart: nový port už restartem není přijat.
- Kontrola balíčků už nezdržuje cyklus a nespouští se po každém restartu znovu.
- Cíle pingu a HTTP se zkoušejí souběžně.
- Stavový soubor se zapisuje jen při změně.

### Vylepšení

- `--check-config` upozorní na neznámá, překlepnutá nebo špatně typovaná nastavení; stejná varování jsou v journalu po startu
  a v `--doctor`. Komentovaný vzor se instaluje jako `/opt/sentinel-agent/agent_config.example.yaml`.
- Konfigurace, která není platný YAML, nemá token nebo má chybnou sekci, to řekne jednou větou a skončí kódem 78: služba se už
  nerestartuje každých 10 sekund.
- U služby jde požadovat, aby běžela (`expect: active`); selhávající nebo restartující se služba přinese poslední řádky
  journalu se skrytými hesly a tokeny (`checks.service_journal_lines`).
- `--doctor` spuštěný jako root zkouší s právy služby a ukazuje také verzi, službu, čtyři root pomocníky a programy, které
  zapnutým kontrolám chybějí.
- `--dry-run` končí souhrnem po kontrolách (čas, počet událostí); `--check <jméno>` spustí jednu.
- Zátěž uživatele je to, co spotřeboval od předchozího kola, ne průměr za celý život procesů.
- Ping, který nejde spustit, se hlásí jako nezkontrolovaný cíl, ne jako nedostupný.
- S hlášením agent říká, co hlídá a co hlídat nemůže (zobrazení je věc serveru).

## 2026.12.126

### Bezpečnost

- Aktualizace už agenta nikdy sama nepřepne na roota. Když jeho uživatel nemůže číst, co potřebuje, instalace řekne, co chybí,
  a agent zůstane bez roota. Drop-in, který zapsal dřívější balíček, se odstraní, váš vlastní zůstane.
- Agent nikdy nezapíše svůj stav ani token přes odkaz nalezený ve svém adresáři.
- Když je server zadaný jménem, zná jeho adresy i část, která provádí blokace, a server zablokovat odmítne. Dokud je nezná,
  neblokuje nikoho a řekne proč.
- Sentinelu se hlásí každé přihlášení roota přes SSH, i pro příkaz bez terminálu, s adresou a otiskem klíče. Stejná se počítají
  dohromady. Sentinel 2026.12.198 upozorní na adresu nebo klíč, které nezná.
- Na souborovém systému připojeném s `noatime` se čtení návnady pozná z auditního logu. Kde nejde ani to, jeden nález řekne, že
  tam návnada fungovat nemůže.
- Agent bez roota už nedostane hesla zapsaná v crontabech a systémových jednotkách: začerní se dřív, než se text změněného
  souboru předá, a také v tom, co si uložila dřívější verze. Změněné heslo se dál ukáže jako
  změněný řádek, hodnota končí tam, kde ji ukončí shell, a sudoers se nezačerňuje nikdy.
- Účet, jehož zamčení nemělo účinek (své spouštěcí soubory předem smazal), se už nehlásí jako zamčený.
- Správce se nezamkne kvůli vlastnímu novému klíči, stejně jako u ostatních spouštěčů.
- Když nejde přečíst `/etc/passwd`, `/etc/shadow` nebo `/etc/sudoers`, nález řekne, že se jejich změny nehlídají.

### Vylepšení

- Nový nález (`agent_package_rights`) řekne, co instalace balíčku Sentinelu na stroji nemohla dát své službě.

## 2026.12.125

### Opravy

- Nález o SUID souborech v dočasném adresáři, kam smí jen root, skončí do minuty po zmizení souborů, i na vytíženém stroji.
  Dosud mohl trvat až den a po označení za vyřešený se vracel.
- V kontejneru se zátěž porovnává s počtem procesorů celého hostitele. Kontejner s jedním procesorem vypadal jako trvale
  vytížený a velké kontroly (SUID soubory, integrita balíčků) v něm běžely jen jednou denně.

## 2026.12.124

### Vylepšení

- Agent se umí k Sentinelu dostat podle seznamu cest v daném pořadí (`sentinel_api.routes`), například přes předávací službu
  v oddělené síti. Když cesta nefunguje, použije další a k první se sám vrátí. Používají se jen uvedené adresy a každá cesta
  má vlastní CA a otisk certifikátu. Samotné `url` funguje jako dřív.
- Nález nízké závažnosti upozorní, že první cesta nefunguje déle než hodinu; `--doctor` zkontroluje každou cestu.
- Předávací služby automatická reakce nikdy nezablokuje, stejně jako server.

### Opravy

- V journalu je důvod, proč se hlášení nepodařilo odeslat; když čekaly události, vypsala se místo důvodu jedna z nich.
- Odpověď, která přichází po bajtech nebo nekončí, už agenta nezdrží: jedno hlášení skončí nejpozději po 30 sekundách.

## 2026.12.123

### Bezpečnost

- Rootovský pomocník, který pro agenta čte, má jen oprávnění potřebná ke čtení a omezená systémová volání. Pomocníci, kteří zasahují, nemají oprávnění nahrávat moduly, restartovat stroj, měnit čas ani sahat na hardware. SECURITY.md popisuje, co která služba smí a proč se agent sám neuzavírá víc.
- Soubory, které agent vytvoří, jsou uzavřené pro ostatní účty.

### Opravy

- Změna konfigurace agenta, kterou člověk uzavřel, se pro stejnou změnu znovu nehlásí (se serverem 194).
- `monitor_outbound`: klient místní služby, který náhodou používá některý ze sledovaných portů, se nehlásí.
- Kontroly zombie procesů a zaseknutého disku už nespouštějí `ps`. Ten z procps 4 (RHEL 10, Debian 13) otevírá prostředí
  každého procesu; na stroji s auditním pravidlem pro odmítnutý přístup tak každé kolo zapsalo stovky auditních záznamů.
- Seznam procesů, který se nepodařilo přečíst, už neuzavře otevřený nález o zombie procesech nebo zaseknutém disku.
- Hledání pokusů o získání práv ohlásí, když nefunguje `sudo -l`; bez něj se nikdo nezamkne.
- Zombie procesy se počítají i tam, kde je `/proc` omezený (`hidepid`).

## 2026.12.122

### Opravy

- `lxc-attach`, který LXC při každém příkazu v kontejneru spouští z paměti, se už nehlásí jako program bez souboru. Porovnává se jeho obsah s nainstalovaným, takže jiný program pod tímto jménem se hlásí dál.

### Vylepšení

- Opakovaná přihlášení přes SSH stejným klíčem se u změněného souboru uvádějí jednou, takže nevytlačí ze seznamu jiné přihlášení.
- Čas změněného souboru už nejde vrátit zpět, a zakrýt tak, kdo byl při změně přihlášen.
- Nový modul jádra nese údaje, podle kterých ho server ohlásí jednou pro všechny kontejnery jednoho stroje.
- Do žurnálu se už nezapisují dva řádky při každém dotazu na rootovského pomocníka (několik tisíc denně; systemd v RHEL 8 je může zapisovat dál). Chyby a výstup pomocníka zůstávají.

## 2026.12.121

### Opravy

- Proces čekající na disk se hlásí jako zaseknutý, jen když čeká i v dalším kole; chvilkové čekání vláken jádra vyvolávalo planý poplach.
- Promiskuitní režim se hlásí, jen když trvá i v dalším kole; krátký sken sítě (třeba ten od Sentinel Alertu) vyvolával planý poplach.
- Procesy, které jen čekají na vlastního potomka, se už nehlásí jako zaseknuté čekání na disk.
- SECURITY.md: změny provedené Ansiblem se hlásí; text na jednom místě tvrdil opak.

### Vylepšení

- Kontrola neúspěšných přihlášení čte jen nové řádky žurnálu, ne každou minutu celé okno.

### Bezpečnost

- Reverzní shell zapsaný na více řádků nebo za dlouhou výplní a program v dočasném adresáři spuštěný přes dynamický zavaděč se poznají; meze popisuje SECURITY.md.

## 2026.12.120

### Security

- Co může místní uživatel nafouknout, už agenta ani jeho rootovského pomocníka nezastaví: velikost souborů s klíči, příkazových řádek, prostředí procesů, záznamů žurnálu, nálezů i fronty neodeslaných nálezů je omezená.
- SUID soubory se najdou i v uzavřených dočasných adresářích a na dalších místních souborových systémech, nejen na kořenovém (`suid_scan_exclude` vynechá přípojné body).
- RHEL: hlásí se změny `passwd`, `shadow`, `group`, `gshadow` a `ld.so.conf`.
- Vlastníka portu ani neúspěšné pokusy o `sudo`/`su` už místní uživatel nemůže podvrhnout.

### Changes

- Nový SUID soubor, modul jádra, člen privilegované skupiny a série neúspěšných `sudo` zůstávají otevřené jeden den, dřív je ukončil hned další cyklus.
- Hlásí se bezpečnostní volby zapsané v nesprávné sekci konfigurace. Šablona v README tam některé měla: zkontrolujte svou.
- Web shell se hlásí jako CRITICAL, jak uvádí dokumentace; webové adresáře, které agent nesmí číst, jsou varování.

### Fixes

- První hlášení po startu zachová otevřené nálezy a oznámí nečisté ukončení, takže agent, který stále padá, už nevypadá zdravě.
- Zaseknutý síťový svazek v `storage.paths` už agenta nezastaví a ohlásí se.
- Plný disk už nevyprázdní soubor se stavem.
- Selhání `apt-get` už neznamená „vše aktuální“.
- Mnoho souborů v `/tmp` už neskryje neměnné soubory cronu a klíčů a kontrola nespouští proces pro každý soubor.
- `monitor_outbound` opět funguje se současným `ss`.

## 2026.12.119

### Changes

- `suspicious_ignore`: absolutní cesta nově odpovídá jen spuštěnému programu, ne libovolnému textu v příkazové řádce. Ostatní položky fungují jako dřív a hlásí se jako nález s nízkou závažností.

### Security

- Uvedení ignorované cesty v argumentech už proces neschová.

## 2026.12.118

- Zombie procesy se hlásí, až když je limit dosažen v `zombie_cycles` cyklech po sobě (výchozí 3, `checks.kernel`),
  takže krátké špičky při startu a zastavování kontejnerů už nevytvářejí nálezy. Varování uvádí až tři rodičovské procesy
  s počty.

## 2026.12.117

- Hádání hesel: zdroj, kterému blokace vypršela a dál selhává, se zablokuje znovu (dřív se 24 hodin přeskakoval).

## 2026.12.116

- **Bezpečnost (vysoká): místní uživatel mohl dlouhými příkazovými řádky zastavit monitoring.** Tajné údaje se maskovaly
  v celé příkazové řádce ještě před ořezáním, což trvalo sekundy na proces. Teď se čte nejvýš 4096 znaků (tajný údaj
  ležící přes tuto hranici se zahodí celý), maskování bloků privátních klíčů už není kvadratické a v jednom cyklu se
  popisuje jen omezený počet AI sessions (30 na účet a nástroj, 200 celkem) a příkazových řádek reverzních shellů (50).
- **AI procesy se poznávají podle programu, ne podle libovolného argumentu.** `tail /var/log/ollama`, `su - gemini` ani
  `vim mcp-server.md` už nejsou AI sessions (a reakce je nemůže ukončit). Počítá se jméno procesu, spustitelný soubor,
  `argv[0]`, skript nebo modul interpretru, jar u `java -jar` a balíček u `npx`/`uvx`.
- **Bezpečnost: místní uživatel už nemůže přes `logger` nechat zablokovat cizí adresu.** Žurnál ssh se čte s poli, která
  vyplňuje sám journald (`_UID=0 _COMM=sshd`). **Změna pro stroje, kde je zdrojem soubor s logem** (jen rsyslog, nebo
  tichý žurnál a nastavené `log_path`): neúspěšná přihlášení se dál hlásí, ale **žádná adresa se neblokuje automaticky**.
  Hláška, že adresa nebyla zablokována, počítá jen pokusy uvnitř časového okna.
- S `response.approval.mode: require` a nainstalovaným `/etc/sentinel/approval.pub` ukončí root pomocník AI sessions jen
  s podepsaným schválením (jedno schválení = jeden účet).
- Soubor shellu větší než 1 MiB se před zamčením zálohuje celý (dřív by ho vrácení zkrátilo); nad 64 MiB se nezamyká.
- Návnadový soubor se kontroluje jednou za čtyři minuty místo každý cyklus, čímž ubude spouštění root pomocníka.

## 2026.12.115

- **Bezpečnost (kritická): napadený účet agenta mohl spustit kód jako root.** Unit dával příkazům roota (krok
  `state_dir.py` před každým startem a celé službě tam, kde se vrací pod roota) `HOME` v adresáři agenta, takže Python
  spustil soubor `.pth` podstrčený do `HOME/.local`. `HOME` teď nevede nikam. Aktualizujte všechny stroje; kde balíček
  upozorní, že existuje `/var/lib/sentinel-agent/.local`, stroj před smazáním prověřte.
- **Bezpečnost (vysoká): instalační skripty šlo přimět změnit vlastníka cizího souboru.** `chown`/`chmod` v
  adresářích, do kterých zapisují jiní uživatelé, teď běží zevnitř adresáře, který drží `find` otevřený (`-execdir`).
- **Root (uid 0) a systémové účty (uid pod 1000, nobody, jména bez záznamu v passwd) se nikdy nezamykají**, ať je v
  konfiguraci cokoli; kontroluje se při sestavení plánu, znovu při provedení a v root pomocníkovi.
- **`authorized_keys2` se hlídá stejně jako `authorized_keys`** (sshd čte oba). Soubor, který už existuje, se po
  aktualizaci jednou ohlásí jako změněný: zkontrolujte, kdo ho tam dal.

## 2026.12.114

- **Root pomocník ověřuje schválení zámku účtu**: s `response.approval.mode: require` a veřejným klíčem serveru v
  `/etc/sentinel/approval.pub` (patří rootovi, kopíruje ho správce, agent si ho nikdy sám nestahuje) pomocník zamkne
  jen se schválením, které server podepsal pro tento stroj, účet a spouštěč, které nevypršelo a použije se jednou.
  Napadený proces agenta už účet sám nezamkne. Vyžaduje Sentinel 2026.12.181. Bez souboru se nic nemění a hlásí to
  nález `agent_approval_key`. Balíček nově závisí na `openssl`.
- **Schválení, které přijde později než hodinu po prohřešku, se provede**, pokud je klíč nainstalovaný: pomocník hledá
  zpětně až k času, kdy návrh vznikl (odmítnuté pokusy sudo/su se dál počítají za hodinu).
- **Volitelný hodinový strop banů** za neúspěšná přihlášení: `playbooks.auth_failures_ban.max_per_hour`, s vlastním
  počítadlem, které drží i root pomocník. Bez něj se nic nemění; `limits.max_per_host_per_hour` a `max_total_per_hour`
  pro tyto bany neplatí.
- Oprava dřívějšího záznamu o schvalování: bany za neúspěšná přihlášení na schválení nečekají.

## 2026.12.113

- **Repozitář, který se nepodařilo stáhnout, se zkusí znovu za hodinu** (jednou), místo aby neúplný výsledek platil
  šest hodin. Chybějící klíč se dřív nezkouší: sám se nespraví.
- **Kontrola aktualizací v root pomocníkovi funguje i na RHEL 8**: dnf 4.7 otevírá databázi historie pro zápis, tam
  jednotka zapisovat nesmí a kontrola tam selhávala (agent se pak jako dřív ptal dnf pod svým účtem). Pomocník teď dává
  dnf vlastní adresář stavu ve své mezipaměti. Zapnuté proudy modulů, vyloučené balíčky a zbytek konfigurace zůstávají
  správcovy a data modulů, která si dnf drží u stavu, se při každém běhu zkopírují. systemd starší než 245 hlásí u
  jednotky `Unknown lvalue` pro `ProtectClock` a `ProtectHostname`; oba řádky přeskočí a jednotka běží.
- **Podepsané repozitáře se načtou i na RHEL 10**: klíče přijaté rootem jsou tam uložené po jednom v souborech
  `<KEYID>.pub` místo klíčenky, takže se do soukromé mezipaměti žádný nezkopíroval a repozitáře zůstávaly jako
  `signature not verified`. S těmito soubory se teď zachází jako s klíčenkami: jen ty, které nemohl zapsat nikdo jiný
  než root, a klíč, který root už nemá, se odstraní.

## 2026.12.112

- **Kontrola aktualizací na RHEL vidí to co správce**: neprivilegovaný agent nedosáhl na repozitář, na který dosáhne
  jen root (vnitřní mirror, klíč nebo certifikát čitelný jen rootem), a jeho aktualizace neviděl. dnf teď běží v root
  pomocníkovi, ve vlastní jednotce (`sentinel-agent-updates`): pevné dotazy jen ke čtení, od volajícího nic nepřebírá,
  má vlastní mezipaměť `/var/cache/sentinel-agent-dnf` a zbytek souborového systému jen ke čtení, takže správcova
  `/var/cache/dnf`, repozitáře a klíče zůstávají beze změny. Jednotka je omezená na 1,5 GB paměti a jeden procesor a
  běží s nejnižší prioritou; dnf se spouští stejně často jako dřív. Agent na něj nečeká, a kde pomocník výsledek nedá,
  zkontroluje aktualizace pod svým účtem jako dřív. Dřívější mezipaměť agenta se smaže.
- **Kontrola aktualizací potřebuje méně paměti**: u velkých repozitářů (EPEL) dnf načítalo desítky tisíc oznámení všech
  druhů, přestože se ptáme jen na bezpečnostní. V soukromé mezipaměti agenta teď dostane jen je; stažený soubor zůstává,
  jak byl, a když se cokoli nepovede, dnf ho přečte celý jako dřív.

## 2026.12.111

- **Repozitáře s podepsanými metadaty už kontrole aktualizací nezmizí**: na RHEL neměla soukromá cache dnf agenta klíč
  k repozitáři s `repo_gpgcheck=1`, dnf se zeptal, odpověď nedostal a repozitář vynechal - jeho aktualizace (i samotného
  agenta) nebyly vidět a otázka se dostala do nálezu (`kernel (Important Is)` místo čísla oznámení). Agent teď používá
  klíče, které pro daný repozitář už přijal root, sám žádný neimportuje ani nepřijímá a repozitář, který nešlo načíst,
  ohlásí.
- **Kontrola aktualizací na RHEL stojí méně**: dnf při každé kontrole načítal seznamy souborů všech repozitářů. Agent
  teď dnf spouští bez nich; kontrole stačí verze balíčků a bezpečnostní oznámení a výsledek je stejný. Na stroji s el9
  a EPEL stála kontrola zhruba třetinu procesorového času. Paměť klesne tam, kde ji berou seznamy souborů; na tomto
  stroji špička (asi 0,9 GB) pochází z bezpečnostních oznámení EPEL a zůstává. Kde dnf takto spustit nejde, a u agenta
  běžícího pod rootem (sdílí systémovou cache dnf), běží dnf jako dřív. Zbytky po zabitém dnf se mažou.

## 2026.12.110

- **OOM se hlídá i v kontejnerech**: kontejner nemá vlastní log jádra, takže kontrola v každém cyklu padala na `dmesg`
  přes root pomocníka, a kde `dmesg` selhal, hlásila přesto OK. Agent teď čte čítač `oom_kill` z cgroup kontejneru
  (cgroup v2), bez roota.
- **Nečitelný log jádra se přizná**: po třech selháních v řadě jeden INFO řekne, že OOM se nehlídá, a `dmesg` se pak
  zkouší jednou za hodinu místo v každém cyklu.

## 2026.12.109

- **Root pomocník stojí méně CPU**: každý dotaz na něj spouští nový proces. Dotazy, které se opakují v každém cyklu
  (naslouchající sockety, log jádra, soubory logů, čtenáři tokenu, fail2ban, integrita souborů, navázaná spojení), teď
  jdou v jednom požadavku (`batch`, jen čtecí socket, pevný seznam operací a příkazů). Proces po odpovědi dál končí
  a sandbox ani seznam povolených operací se nezmírňují. S pomocníkem, který `batch` nezná, se agent ptá po jednom.
- **Pomocníci už kvůli konfiguraci nenačítají celého agenta**, což byla většina ceny kontroly návnady a souborů logů.
- **Synchronizace času se kontroluje jednou za 10 minut** místo v každém cyklu (každá kontrola spouštěla
  `systemd-timedated`).

## 2026.12.108

- **Zamčená auditní pravidla se hlásí**: s `auditctl -e 2` nejde sledování návnadového souboru přidat a čtení se pak
  hlásilo bez čtenáře, aniž by na to něco předem upozornilo. Nově to řekne jeden WARNING (`agent_decoy_watch`) i s tím,
  jak pravidlo doplnit, a OK přijde, jakmile sledování existuje nebo už není potřeba. Jen tam, kde se návnada používá
  a je zapnuté `checks.decoy.audit`.
- **`ignore_exe` funguje pro AIDE v Debianu**: `dailyaidecheck` spouští `aide` pod účtem `_aide`, ne jako root.
  Vyjmenovaný `/usr/bin/aide` (přesně tato cesta, tento systémový účet) se nově počítá také; každý jiný program dál jen
  jako root a ostatní podmínky se nemění, včetně té, že `aide` ve chvíli, kdy agent čtení zjistí, ještě běží.

## 2026.12.107

- **Certifikát, který nelze zkontrolovat, se hlásí**: cesta uvedená v `checks.security.ssl_certs`, která chybí, není
  obyčejný soubor, nedá se číst nebo v ní není certifikát, je nově WARNING a nepřeskakuje se. Bez uvedené cesty se nic
  nemění. Agent běží jako `sentinel-agent` a do `/etc/letsencrypt/live` obvykle nevidí: uveďte čitelnou kopii
  `fullchain.pem`.

## 2026.12.106

- **Prahy konce platnosti certifikátů lze nastavit**: `checks.security.ssl_warn_days` (výchozí 14) a
  `checks.security.ssl_crit_days` (výchozí 3). Hodnota, která není kladné celé číslo, ponechá výchozí; práh varování
  nižší než kritický se zvedne na kritický.

## 2026.12.105

- **Root pomocník: nejdřív standardní vstup a výstupy**: stdin, stdout a stderr všech procesů se čtou dřív než ostatní
  otevřené soubory kohokoli. Na stroji s velmi mnoha otevřenými soubory mohl limit nechat pozdější procesy bez nich
  a kontrola reverse shellu je neviděla.
- **Nová kontrola `check_config_copies`**: WARNING, když je v `/etc/sentinel` nebo `/etc/sentinel-overwatch` kopie
  konfigurace či tokenu agenta nebo reportéru (`.bak`, zbytek po editoru apod.), kterou může číst kdokoli. Zjišťují se
  jen jména a oprávnění, jednou za hodinu; žádný soubor se neotevírá.
  Vypíná se `checks.agent_protect.config_copies: false`.

## 2026.12.104

- **Nová kontrola `check_audit_log_writing`**: WARNING, když je auditd povolený a běží, ale do svého logu nezapsal víc
  než 7 dní (nebo log neexistuje). Zjišťuje se jen čas souboru, jednou za hodinu. V kontejnerech a při
  `write_logs = no`, `log_format = NOLOG` nebo `local_events = no` se nehlásí nic.
  Vypíná se `checks.agent_protect.audit_writing: false`.
- **Opraven falešný nález o nefunkčním zjišťování čtenářů**: `ausearch`, který skončí s 1 a nic nevypíše (4.0.2),
  znamená žádnou shodu, ne chybu. Totéž u kontroly, kdo četl konfiguraci agenta.

## 2026.12.103

- **Návnadové soubory v kontejnerech** (Proxmox hostitel s auditními pravidly `decoy_ct<vmid>`): agent hostitele
  nahlásí, kdo soubor četl (čas, program, příkazový řádek se zamaskovanými tajemstvími, uid, pid). Nález z kontejneru
  už neradí instalovat auditd dovnitř kontejneru; u chybějícího záznamu radí ověřit, že auditd opravdu zapisuje.
- **`checks.decoy.ignore_exe`** (ve výchozím stavu prázdné): čtení vyjmenovanými zálohovacími démony se nehlásí, ale
  jen když audit log doloží, že každé čtení provedl právě tento program hostitele, spuštěný rootem a stále běžící.
- **Stroje s velmi mnoha procesy**: když se do odpovědi root pomocníka nevejdou všechny příkazové řádky a otevřené
  soubory, teď se to hlásí (po třech cyklech po sobě, stejně tak i konec). Uživatelé se střídají, takže jeden
  s tisíci procesy už nepřipraví o podrobnosti všechny ostatní.
- **Méně neškodných věcí se maskuje** v příkazových řádcích: `--no-auth --port 8`, `--two-pass --epochs 3`,
  `google-auth`, `rsync -u a:/b`, `sudo -u uzivatel:skupina`.

## 2026.12.102

- **Stroje s omezeným `/proc` (`hidepid=`)**: agent bez roota viděl jen vlastní procesy, kontroly procesů tak byly
  bez upozornění slepé. Ostatní procesy teď dodává čtecí root pomocník, jednou za cyklus; `ps` tam běží přes něj.
  Nová kontrola `check_process_visibility` hlásí, když cizí procesy nejsou vidět.
- **Tajemství v příkazových řádcích** se maskují ve všech nálezech a výpisech procesů: víc tvarů voleb
  (`--db-password x`, `sshpass -p`, `curl -u jmeno:heslo`, `DB_PASS=`, token ve webové adrese), hodnoty s mezerami
  a adresa modelu u AI relace.
- **Redakce je rychlá** i u dlouhého textu plného webových adres.
- **Jména, která nejsou platné UTF-8** (názvy procesů, příkazové řádky, názvy souborů, výstupy příkazů), už proces
  před kontrolami neskryjí a kontrolu nezastaví; takové bajty se zobrazí jako `\xNN`.
- **Dlouhý komentář v `authorized_keys` nebo dlouhý řádek crontabu už agenta nezdrží**; hlášené řádky se ořezávají
  na 2000 znaků.
- **Soupis procesů od root pomocníka se vejde do limitu odpovědi** při libovolném počtu procesů a dlouhých cestách;
  dřív se vynechají podrobnosti než procesy a vynechané procesy se hlásí.
- **Sken síťových souborových systémů**: přeskakuje se jen adresář `.snapshot` / `.snapshots`, který patří rootovi
  a nikdo jiný do něj nesmí zapisovat.

## 2026.12.101

- **Sken síťových souborových systémů po restartu agenta**: další dávka přijde, když na ni je čas, ne až o celý interval
  později.
- **RHEL: restart agenta už nespouští dnf znovu**: výsledek kontroly aktualizací se ukládá do stavového adresáře
  a použije se za stejných podmínek jako ten v paměti (nejvýš 6 h, stejné balíčky, stejná konfigurace repozitářů,
  stejná verze agenta).
- **RHEL: dnf při kontrole aktualizací běží s nejnižší prioritou CPU a ve volném čase disku**. Když pak nedoběhne
  v časovém limitu, další pokusy téhož běhu agenta mají běžnou prioritu.

## 2026.12.100

- **Sken síťových souborových systémů**: i sám skenující proces běží s nejnižší prioritou CPU a jen ve volném čase disku
  a nepálí procesor na dlouhé frontě čekajících adresářů. Adresář, který nejde otevřít z jiného důvodu, než že zmizel
  (například nedostupný server), se počítá jako nečitelný. Když je nastavená cesta odkaz a jeho cíl se změní, nálezy
  a pokrytí starého cíle se zahodí.

## 2026.12.099

- **SUID/SGID soubory na síťových souborových systémech připojených bez `nosuid`** (NFS, GPFS, DPC, ...): nová kontrola,
  ve výchozím stavu vypnutá (`checks.network_suid.enabled`), jen hlásí. Prochází po malých a přibržděných dávkách od
  uložené pozice, na zaseknutý mount nikdy nečeká vejde se do pevných limitů paměti, ať uživatelé na share uloží cokoli, a říká, kolik toho prošla. Čtecí root pomocník má pro uloženou pozici
  vlastní stavový adresář (`/var/lib/sentinel-agent-netsuid`).

## 2026.12.098

- **Přísnější jednotky root pomocníků**: žádné namespaces, jen nativní systémová volání, chráněné jméno stroje; akční a
  návnadový pomocník navíc nečtou log jádra a návnadový má filtr systémových volání.
- **Změny SSH klíčů, cronu a systémových souborů říkají kdo**: relace se zdrojovou adresou, přihlášení přes SSH kolem
  změny (uživatel, adresa, otisk klíče) a moduly Ansible spuštěné jako root, jen ze záznamů
  roota v journalu. Pouhé přeskládání authorized_keys nebo crontabu
  je jen informace, bez důkazů a automatické reakce. Změna voleb klíče je pojmenovaná. Veřejné klíče nahrazují otisky.
- **RHEL: metadata dnf neprivilegovaného agenta mají jedno místo** (`dnf-cache` ve stavovém adresáři) místo
  `/var/tmp/dnf-sentinel-agent-*`, které se smaže. Soubory, které si z nich dnf sestavuje, se po kontrole zahodí a
  kontrola běží každých 6 hodin nebo po změně balíčků. Metadata se obnoví po 6 hodinách i tam, kde má systém
  `metadata_expire=never` (kontrola aktualizací dál používala první stažení).

## 2026.12.097

- **Nález „zablokováno po opakovaných neúspěšných přihlášeních“ říká kdo, co a jestli zákaz platí**: u každé adresy
  reverzní jméno, cílové účty, otisky klíčů a zda jsou tu oprávněné, počet pokusů, kdy byla zablokována, na jak dlouho
  a jestli zákaz ještě platí. Jméno zkoušené méně než třikrát, které tu není účtem, se jen započítá (může to být
  omylem zadané heslo). Jakmile jsou zákazy starší než den a skončily, agent nález dál neposílá.
- **Kontrola záloh PBS už kvůli právům neříká „no datastore found“**: seznam datastorů a názvy snapshotů čte přes root
  pomocníka (`pbs_scan`, bez argumentů). Co číst nesmí, hlásí jako problém přístupu (`agent_backup_pbs_access`), ne jako
  selhání zálohy.
- **Konec hlášení „restartován ručně“ hned po aktualizaci**, když službu restartoval někdo jiný (třeba Overwatch po
  upgradu přes rpm): jiná verze po startu nebo balíček instalovaný v posledních 10 minutách znamená aktualizaci.
- Hlášení o zákazech a restartech jmenují své události, takže Sentinel 2026.12.167 znovu nezaloží nález, který člověk
  uzavřel.
- Root pomocník pojmenuje operaci, která běží déle než 120 s (jednotka ji po 180 s ukončí a neřekne kterou).
- Soubory jednotek se instalují s právy 0644: systemd už nepíše „marked world-inaccessible“.

## 2026.12.096

- Log ssh se čte po řádcích: při velmi velkém útoku ho kontrola neúspěšných přihlášení nenačítá celý do paměti
  a pomalejší čtení započítá to, co stihlo (limit nově 90 s).
- **Root pomocník zablokuje adresu jen tehdy, když neúspěšná přihlášení najde sám** (stejný parser, stejné okno
  i `threshold`), ne na slovo neprivilegovaného agenta. Odmítnutá žádost o zablokování se nezapočítává do hodinového limitu
  reakcí.
- **Root pomocník ignoruje `undo_dir`** z konfigurace: skripty pro vrácení a zálohy jdou do
  `/var/lib/sentinel-agent-root`.
- **Konec hlášení „restartován ručně“ po aktualizaci** nástrojem, u kterého není vidět správce balíčků (modul `dnf`
  v ansiblu): agent pozná drop-in, který balíčkové skripty vytvářejí kolem vlastního restartu.
- Nález o HTTP kontrole, cíli pingu, službě, připojeném svazku, cestě úložiště nebo certifikátu, který byl
  z konfigurace odebrán, se uzavře, místo aby se posílal donekonečna.
- Eskalace účtů: jeden nález na stroj se vším z poslední hodiny, potom OK. Dřív se nálezy nikdy neuzavřely a na
  serveru se navzájem přepisovaly.

## 2026.12.095

- Nové spouštěče zamčení účtu za porušení pravidel: `escalation:new_uid0`, `suid`, `reverse_shell`, `exploit`,
  `sudo_denied` a `authorized_keys` (tam, kde jsou uživatelské klíče zakázané). Dokud nejsou v `triggers` playbooku,
  nic se nemění; potom každý běží v `dry_run`, dokud není i v `live_triggers`. Účet se určuje jen z údajů jádra, nikdy
  z textu v logu. Crontab dál nezamkne nikoho. Smazaný nebo memfd program zamyká jen tehdy, když běží s právy roota
  za běžné přihlášení, SUID soubor jen když auditní log ukazuje, kdo ho nastavil; zbytek se jen hlásí. Účty s plným
  sudo se nezamykají nikdy.
- **`persistence:authorized_keys` teď také vyžaduje `live_triggers`** a root pomocník si před zamčením každý
  spouštěč sám ověří: napadený agent už nedosáhne zamčení účtu pouhým jmenováním spouštěče.
- Dlouhá příkazová řádka už nezdrží hledání reverzních shellů.
- Každé hlášení říká, s jakými právy proces opravdu běží, změřeno na stroji: `root`, `limited` (capabilities nebo
  odpovídá root pomocník), nebo `none`. Zobrazí to Sentinel 163, starší server údaj přehlíží. Overwatch ho posílá
  také, jakmile má stroj tuto verzi agenta.
- Root pomocníci už nekončí jako selhané jednotky, když klient zmizí dřív, než dostane odpověď (reporter se při
  aktualizaci restartoval, nebo přestal čekat): místo tracebacku je v žurnálu jeden řádek. Selhanou instanci navíc
  systemd uklidí, takže nezůstane viset v seznamu.
- Overwatch už nehlásí u své jednotky „RefuseManualStop is off“: jeho jednotka to nastavení nikdy neměla. U jednotky
  agenta se vyžaduje dál.

## 2026.12.094

- **Na Debianu a Ubuntu se znovu hlídají neúspěšná přihlášení.** Prázdná odpověď jednotky `sshd` bránila čtení
  jednotky `ssh`, takže tam nevznikl ani nález, ani blokace útočníka hádajícího hesla. Po aktualizaci obojí zase
  funguje, včetně `auth_failures_ban` tam, kde je nastavený na `execute`.
- **Komentář `Ansible managed` už neskryje změnu** hlídaného souboru. Hlásí se i změny provedené Ansiblem (nález
  uvádí, že soubor komentář nese) a počítají se pro nastavenou reakci.
- **Playbook `compromised_account` se provádí.** Pomocný proces četl jinou sekci konfigurace než agent
  (`checks.security.auto_response`), takže plán byl vždy prázdný.
- **Účty zamyká jen tam, kde je zapnutý výslovně.** Bez vlastního `mode` zůstává v `dry_run`, i když je
  `auto_response.mode` nastavený na `execute`. Zamykání zapne `playbooks.compromised_account.mode: execute`; předtím
  zkontrolujte `never_lock.users` a `never_lock.uid_below`.
- **Crontab nikdy nikoho nezamkne:** jeho změna se hlásí, spouštěč `persistence:cron` se ignoruje.

## 2026.12.093

- **Jméno uživatele už neurčí, která adresa se zablokuje.** Adresa neúspěšného přihlášení se bere jen z místa, kam
  ji píše sshd a PAM; jméno obsahující „Accepted “ už spojení neskryje.
- Pomocník s rootem na požadavek, kde operace není název nebo je JSON zanořený do tisíců úrovní, odpoví chybou
  a nespadne.
- Testy spuštěné pod rootem už nezapisují do skutečných stavových adresářů.

## 2026.12.092

- Hlásič bez roota (Overwatch) může spravovat návnadový soubor: vlastním socketem, který umí jen kontrolu
  návnady a nic jiného. Kde na stejném stroji běží agent, patří návnada jemu.

## 2026.12.091

- Konfigurace vrácená na `root:root` (nástrojem pro správu) už po restartu agenta nezastaví: krok před startem
  skupině agenta znovu povolí čtení a zapíše to do journalu.

## 2026.12.090

- **Root helper vydává a dělá méně.** Soubory s hesly ho opouštějí jen jako otisky po účtech, nikdy jako obsah.
  Ukončuje jen AI relace, které sám najde podle konfigurace patřící rootovi (playbook musí být zapnutý a čas startu
  procesu musí sedět). Banuje jen při nastaveném playbooku a nikdy server Sentinelu.
- **Zálohy při zamčení účtu** jsou ve vlastním adresáři reakcí, s vlastníkem a právy originálu; odemykací skript
  cílový soubor nahradí, místo aby do něj zapisoval.
- **Velké odpovědi se už neztrácejí:** limit je vyšší a seznamy, které mohou nafouknout místní uživatelé, se ořežou
  a ořez je uvedený.
- Soubor s tokenem zůstává čitelný tam, kde ho ACL povoluje sondě Aegis. Kontrola neměnných souborů prohlédne
  dočasné adresáře, i když seznam klíčů není k dispozici. Prázdné čtení souboru s klíči už nerozbije jejich soupis.
  Balíček navíc odebírá skupině zápis do konfigurace agenta.
- **Nález o návnadovém souboru** uvádí čas čtení na minuty, a když čtenáře nelze určit, řekne proč.

## 2026.12.089

- **Neodpovídající root helper se už nečte jako prázdný systém.** Kontrola integrity souborů, sken SUID/SGID, soupis
  klíčů a kontrola logů cyklus přeskočí a ponechají baseline; po třech selháních za sebou přijde `WARNING`
  (`agent_root_helper`) s tím, která kontrola neběží. Sken SUID na výsledek nově čeká dost dlouho (klient 150 s,
  jednotka `RuntimeMaxSec=180`).
- **Čtecí operace helperu fungují i na hostu bez `agent_config.yaml`** (jen Overwatch): platí výchozí hodnoty.
  Operace, které něco mění, config dál vyžadují.
- **`check_token_reads` funguje bez roota** (nová operace helperu `token_reads`) a nikdy nehlásí OK, když se audit
  log nepodařilo přečíst.
- **Změněný soubor v `/root`, crontabech nebo `sudoers.d` už agent bez roota nehlásí jako smazaný.** Obsah, který
  nejde přečíst, se hlásí jako neznámý a předchozí otisk obsahu zůstává.
- **Roura, zařízení nebo obří soubor na místě hlídaného souboru sken nezablokuje ani nevyčerpá paměť.** Roura a
  zařízení se ohlásí jako změna a nečtou se; nad 16 MiB se nehashuje. Kontrola integrity symlinky dál nenásleduje;
  soupis klíčů je následuje (stejně jako sshd), jen na běžné soubory a do 1 MiB.

## 2026.12.088

- **Nová kontrola `check_reporter_unit` (A11b): nadstavba nad tímto kódem (nastavené `kind`, např. Overwatch) teď
  posuzuje svoji vlastní systemd jednotku** (`sentinel-<kind>.service`), včetně záchranného drop-inu
  `10-package-run-as-root.conf` z vlastního balíčkování. `check_agent_unit` (A11) tohle u reporteru vždy
  přeskakoval, protože se díval jen na `sentinel-agent.service` - u reporteru špatnou jednotku. Umožňuje
  Sentinelu ukázat, jestli Overwatch reporter běží bez roota, stejně jako už to umí u agenta.

## 2026.12.087

- **Jen balíčkování: postinst teď sám opravuje skupinu `/etc/sentinel/agent_config.yaml`** (a ACL na
  `/etc/sentinel`, kde je adresář `0750`) při každé instalaci i upgradu, místo spoléhání jen na to, co soubor
  spravuje (typicky ansible). Nalezeno naživo (2026-12-23): ručně opravený stroj se při dalším upgradu balíčku
  vrátil zpátky do záchranné sítě (root), protože externí správa mezitím skupinu znovu nastavila na `root`.
  Balíček už na tomhle načasování nezávisí.

## 2026.12.086

- **`check_log_integrity` (A27) pořád volala `os.stat()` přímo na soubory přihlašovacích/audit logů** — uniklo
  to odebrání capability ve verzi 085. Nalezeno naživo (2026-12-23, první neprivilegovaný stroj v provozu):
  `/var/log/audit` je na RHEL typicky `0700` root:root, takže `os.stat()` bez capability skončila
  `PermissionError` — k nerozeznání od skutečného smazání souboru — a vznikl falešný kritický nález
  "audit.log smazán (zahlazování stop?)" na stroji, kde se nic nestalo. Nová operace pomocníka `log_stat()`
  (stat nakonfigurovaných log souborů jako root, vrací inode/velikost nebo `None`); kontrola se na ni deleguje,
  když neběží jako root.

## 2026.12.085

- **Agent už vůbec nenese `CAP_DAC_READ_SEARCH`; vše, co ji potřebovalo, se teď deleguje na `root_helper.py`.**
  Capabilita se používala na víc, než popisoval jediný zdokumentovaný důvod (kompatibilní čtení tokenu pro starší
  Aegis): kontrola integrity kritických souborů a persistence (soubory kolem `/etc/shadow`, `sudoers`, cron/at
  spooly, systemd timery, `authorized_keys` v domovských adresářích), sken SUID/SGID po celém souborovém
  systému, otisky SSH klíčů a SMART. Nové operace pomocníka `fim_scan` (jedno zabalené volání na cyklus pro
  celý průchod objevení+hashování — domovské adresáře, `/root`, adresář crontabs a spool `at` nejde bez roota
  ani vypsat), `file_content` (jen pro cestu, kterou pomocník sám právě sleduje — nikdy nevěřeno volajícímu),
  `suid_files`, `home_ssh_keys`; SMART teď jde přes existující obecný seznam povolených příkazů (`command`).
  `AmbientCapabilities=CAP_DAC_READ_SEARCH` odstraněno z jednotky i z instalačního/upgradového self-testu balíčku
  (stroj, jehož konfigurace ještě není čitelná pro skupinu/všechny, spadne do běhu služby jako root — stejný
  mechanismus, jaký se už používá pro starší Aegis). Při ověřování navíc nalezeno a opraveno: `audit_chain`
  (ověřuje vlastní tamper-evident řetěz reakcí pomocníka) nikdy nebyl zapojený do operací pomocníka, takže ho
  neprivilegovaný agent nikdy doopravdy neověřil.

## 2026.12.084

- **Sledovací pravidlo auditd u návnady se teď obnovuje v každém cyklu, ne jen při vzniku souboru.** U už
  existujícího, nedotčeného souboru se `ensure_audit_watch` po cyklu vzniku už nikdy nezavolalo — povýšení na
  tuto funkci, restart stroje nebo restart auditd (jeho vlastní netrvalá pravidla `auditctl -w` restart
  nepřežijí) nechaly soubor bez pravidla a žádné čtení by se nepřiřadilo. Bez dodatečné ceny, je to nečinné.

## 2026.12.083

- **Návnadový soubor teď pojmenuje, kdo ho přečetl, pokud to auditd umí říct.** `checks.decoy.audit` (ve
  výchozím stavu zapnuto) přidá pravidlo sledování auditd, pokud auditd běží, je dostupný a odemčený; čtení se
  pak ve zprávě nálezu přiřadí ke konkrétnímu uid, přihlašovacímu uid (přežije `su`/`sudo`), pid a jménu příkazu.
  Bez auditd nebo s `audit: false` potichu a neškodně beze změny.

## 2026.12.082

- **Adresář se stavem se přesune ze starého sdíleného místa i na senzoru Aegis**, jakmile je Aegis 2026.12.006+.
  Nalezeno naživo: po 081 agent běžel pod vlastním účtem, ale adresář zůstal `root:root`, takže běžel dál, dál
  pushoval, ale potichu přestal ukládat svůj lokální stav. Stejná kontrola verze jako v balíčkové opravě 081,
  teď v kódu, který soubory opravdu přesouvá.

## 2026.12.081

- **Jen balíček: agent může běžet pod vlastním účtem i na senzoru Aegis.** Aegis 2026.12.006+ má vlastní
  `CAP_DAC_READ_SEARCH`, který obchází oprávnění souboru bez ohledu na vlastníka — ověřeno na skutečném souboru
  v módu 600 patřícím jinému neprivilegovanému účtu. Jen starší Aegis bez té capability pořád potřebuje agenta
  na rootu, aby token přečetl.

## 2026.12.080

- **Pomocník s rootem důvěřuje i sdílené skupině**, ne jen vlastnímu účtu. Jiná místní služba (Sentinel Overwatch
  na správcovském uzlu) se ho může zeptat taky, jakmile se ve svém balíčku přidá do skupiny
  `sentinel-helper-clients` — pomocník nikdy nemusí znát její jméno. Čtecí socket je podle toho čitelný i
  skupinou (dřív jen vlastníkem, takže to předtím nic neměnilo, i kdyby skupina existovala); jednotky socketu se
  teď při každé instalaci/upgradu restartují, aby se změna oprávnění opravdu projevila na už běžící.
- **Vystavuje přihlášeného uživatele a zdroj SSH** procesu (`loginuid`, úzce jen adresa z `SSH_CONNECTION`, nic
  jiného z prostředí) pro kontrolu Overwatche „AI agent pod rootem“.

## 2026.12.079

- **Data pro clustery (`checks.cluster_host`, ve výchozím stavu vypnuto):** zátěž CPU a uptime, uživatelé nad
  nastavitelným podílem celkového CPU nebo paměti, čtení ze senzorů IPMI mimo ok/ns a výsledek nastavitelného
  testovacího skriptu stroje, pro souhrn clusterů v Sentinel Supervisoru. Každá část nese vlastní stav
  (ok/fail/unknown) a čas; chybějící nástroj nebo nenastavený skript se hlásí jako unknown, nikdy jako v pořádku.

## 2026.12.078

- **Opraveno: nejasné vlastnictví stavového adresáře mohlo shodit start služby do smyčky.** Kontrola, která
  předává `/var/lib/sentinel-agent` neprivilegovanému uživateli, teď jen zaloguje, když vlastník není ani root, ani
  ten uživatel, a adresář nechá být, místo aby to shodilo celého agenta při každém restartu. Nalezeno naživo, na
  pracovní infrastruktuře, po naší vlastní nesouvisející chybě, která nechala adresář patřit nahodilému číslu;
  služba se zotavila, jakmile jsem to číslo ručně opravil, ale sama kontrola nikdy neměla být fatální.

## 2026.12.077

- **Opraveno (jen balení, beze změny kódu):** skript `%pre` v rpm, který zakládá účet, běží jako samostatný skript
  oddělený od `%post` a neviděl funkci pro založení účtu definovanou jen tam — upgrade přes rpm všude selhal rovnou
  (exit 127). Vydání 2026.12.076 to opravilo jen pro `.deb`; toto vydání nese stejnou opravu pro `.rpm`, tentokrát
  ověřenou skutečným `rpm -U` od začátku do konce, ne jen přes `dpkg`.

## 2026.12.076

- **Opraveno:** instalace se mohla zaseknout v polovině (napůl nastavený balíček), kdykoli bylo zvolené UID/GID
  servisního účtu na daném stroji už obsazené; záložní cesta sama spustila vlastní bezpečnostní pojistku skriptu
  za vzácné kombinace podmínek. Nalezeno dřív, než se to dotklo jakéhokoli pracovního stroje.
- **Bezpečnost pevného UID/GID:** kontrola volného čísla je teď podle ČÍSLA (`getent passwd`/`getent group`), ne
  podle jména účtu — adresářová služba (LDAP/SSSD) může vystavit identitu pod libovolným jménem na tom čísle,
  neviditelnou pro kontrolu, která se ptá jen na „sentinel-agent". Pevná čísla přesunuta do systémového rozsahu
  (pod 1000), který adresářová služba nikdy nepřiděluje, a před vydáním ověřena jako volná (nejen na našich
  strojích) na pěti infrastrukturních strojích a třech login uzlech s SSSD.

## 2026.12.075

- **Služba už neběží pod rootem.** Běží pod vlastním uživatelem `sentinel-agent` s jediným oprávněním
  (`CAP_DAC_READ_SEARCH`, jen čtení). To, co ještě root vyžaduje, dělá malý pomocník, který balíček nainstaluje a
  systemd ho spouští jen na vyžádání přes sockety: čtení `/etc/shadow`, `sshd -T`, SMART, výpisy firewallu a
  `fail2ban`, spustitelný soubor/pracovní adresář/otevřené soubory cizího procesu, blokaci adresy, zamčení shellu a
  návnadový soubor. Kontroly, které si samy nedokážou poradit, se pomocníka zeptají samy, nic jiného se nemění. Když
  se uživatele nebo socket pomocníka nepodaří založit, balíček se jako dřív vrátí na roota a řekne proč.
- **Otestováno:** porovnání každé kontroly, root proti novému neprivilegovanému nastavení, s nulovým rozdílem v
  celém obsahu hlášení (ne jen stavu) na Debianu 13, Rocky 9 a skutečné instanci Raspberry Pi 5; penetrační test
  (`tools/pentest-agent.sh` v monorepu) potvrdil záchyty a to, že pomocník odmítne cizího uživatele, zmrzačené
  požadavky i zahlcení.
- **Přesunutý stav:** vlastní soubory agenta (token, stav, logy, skripty na odemčení, značka návnady) teď žijí v
  `/var/lib/sentinel-agent`, ne ve vlastním adresáři serveru Sentinel; přesunou se jednou samy při upgradu. Sonda
  Aegis (která stále čte token agenta) zůstává nedotčená.
- **Opraveno:** ověření neporušenosti místního záznamu reakcí kontrolovalo jen vlastní (teď prázdnou) kopii agenta;
  když agent reakce deleguje pomocníkovi, zeptá se na jeho řetězec i jeho.

## 2026.12.074

- **Návnadový soubor, ve výchozím stavu zapnutý:** `/root/.recovery-api.conf` (jen pro roota) vypadá jako přístupové údaje k API pro nouzovou obnovu. Jeho přečtení je kritický nález. Nic neposlouchá ani se nespouští, cizí soubor téhož jména se nikdy nemění, `checks.decoy.enabled: false` ho odstraní. Zálohy a antivir nad `/root` potřebují výjimku.

## 2026.12.073

- **Konec zprávy „nikdo nebyl zablokován“:** kontrola, která blokuje zdroje hrubé síly, už po uplynutí 24hodinové lhůty nehlásí, že nebylo nic zablokováno. Ta zpráva měnila text nálezu, který smí zavřít jen člověk, a posílala zbytečně oznámení s vysokou prioritou. Dřív vzniklý nález zůstává, dokud se nezavře; při novém zablokování se nahlásí znovu.

## 2026.12.072

- Beze změny chování. Vydání slouží k ověření celého řetězce: balíčky jsou podepsané release klíčem a role Ansible před instalací nové verze ověřují oddělený podpis `.deb` (nebo podpis uvnitř `.rpm`).

## 2026.12.071

- **Dokumentace:** README má tabulku, která u každé ze 64 kontrol říká, který klíč pod `checks:` ji vypíná a zda běží bez konfigurace; test selže, když kontrola nemá řádek nebo když kód klíč nikdy nečte.

## 2026.12.070

- **Hlášení po aktualizaci:** stavový soubor si pamatuje verzi agenta. Liší-li se verze při startu (aktualizace balíčku), první cyklus kontrol pošle navíc jednu událost `agent_upgrade`: stará a nová verze, kolik kontrol proběhlo a které selhaly (`OK`, nebo `WARNING` se jmény). Při čisté instalaci nebo nezměněné verzi nic; první aktualizace na tuto verzi se nahlásit nedá, protože předchozí stav verzi ještě neobsahuje.
- **`--doctor`:** `sentinel_agent.py --doctor` srozumitelně vyhodnotí instalaci: konfiguraci (i rozbitou), práva souboru s tokenem, adresář stavu, adresu serveru (holé HTTP, pin), spojení (certifikát, vypršení času, firewall) a hodiny podle hlavičky `Date`. Token se nikdy nevypisuje; při chybě návratový kód 1.
- **Oprávnění kontejnerů:** nová kontrola `agent_containers` (vypnutá; `checks.containers.enabled: true`) jmenuje kontejnery Docker nebo Podman, které jsou privilegované, mají připojený socket kontejnerů, používají host síť nebo PID jmenný prostor nebo mají `SYS_ADMIN`; `allow` uvádí ty zamýšlené.
- **Stáří záloh restic, borg a rsnapshot:** nová kontrola `agent_backup_repos` (vypnutá; `checks.backup.repos`) čte čas posledního běhu lokálních repozitářů ze souborů, které nástroj mění, heslo není třeba. Velikost se nekontroluje.
- **Opakované restarty služeb:** nová kontrola `agent_service_restarts` (vypnutá; `checks.system.monitor_service_restarts: true`) jmenuje služby, které systemd restartoval `service_restarts_warn` (5) nebo vícekrát; jedno volání `systemctl show`.
- **Správce nezamkne blokace:** je-li `auth_failures_ban` v režimu `execute`, agent každou hodinu kontroluje adresy aktuálních vzdálených přihlášení a hlásí `agent_self_admin`, když některou nic nechrání (vlastní adresa, brána, DNS, server Sentinelu, `protected_networks`).
- **Špatné hodiny agenta neodříznou:** po odmítnutí kvůli času agent podepisuje časem Sentinelu a hlásí nález `agent_clock` (zkontrolujte NTP); zavře se, až budou hodiny správně. Vyžaduje Sentinel 2026.12.150.
- **Neúspěšná přihlášení si najdou log sama:** bez `unit` se čte žurnál pro `sshd` a potom `ssh` (Debian); bez žurnálu se čte soubor `log_path`, nebo `/var/log/auth.log` a `/var/log/secure`. Stejná data používá i ban playbook `auth_failures_ban`.
- **Žádný nález pro restart, který způsobí aktualizace:** hlášení `agent_self_restart` o restartu správcem balíčků (INFO) je ve výchozím stavu vypnuté, takže každé nasazení neotevře nález, který se musí zavírat ručně. `checks.agent_protect.package_restart_note: true` ho vrátí. Restart rukou a nečisté zastavení se hlásí jako dřív.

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

- **Reakce mohou čekat na správce.** S `response.approval.mode: require` (výchozí `auto`, nic se nemění) se reakce v režimu `execute` (ukončení AI procesů, zámek shellu; bany za neúspěšná přihlášení se nikdy nezdržovaly) nespustí hned: plán odejde do Sentinelu jako návrh a spustí se až po schválení správcem, přes všechny obvyklé kontroly. `immediate_triggers` vyjmenuje jisté detekce, které nečekají; zamítnutý plán se po dobu `max_age_hours` nenavrhuje znovu; starší schválení se nespustí. Bez serveru, který schvalování umí, se nespustí nic.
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
