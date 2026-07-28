import sys, subprocess, re, requests, concurrent.futures, os, time, json, platform, zipfile, shutil, argparse
from datetime import datetime
from random import uniform
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import urlopen, Request

MIN_TIMEOUT = 0.2
MAX_TIMEOUT = 0.5
CACHE_DIR = Path("cache")
CACHE_DIR.mkdir(exist_ok=True)

VENDOR_RULES = {
    'aws': {'patterns': ['amazon', 'aws', 'ec2', 'amazonservices', 'cloudfront'], 'name': 'AWS'},
    'azure': {'patterns': ['microsoft', 'azure', 'trafficmanager', 'azurewebsites'], 'name': 'Azure'},
    'gcp': {'patterns': ['google', 'gcp', 'google cloud', 'firebaseapp'], 'name': 'Google Cloud'},
    'cloudflare': {'patterns': ['cloudflare'], 'name': 'Cloudflare'},
    'akamai': {'patterns': ['akamai'], 'name': 'Akamai'},
    'fastly': {'patterns': ['fastly'], 'name': 'Fastly'},
    'shopify': {'patterns': ['shopify'], 'name': 'Shopify Inc.'},
    'squarespace': {'patterns': ['squarespace'], 'name': 'Squarespace, Inc.'},
    'zendesk': {'patterns': ['zendesk'], 'name': 'Zendesk, Inc.'},
    'atlassian': {'patterns': ['atlassian'], 'name': 'Atlassian'},
    'wix': {'patterns': ['wix'], 'name': 'Wix'},
    'wordpress': {'patterns': ['wordpress'], 'name': 'WordPress.com'},
    'ghost': {'patterns': ['ghost'], 'name': 'Ghost.org'},
    'webflow': {'patterns': ['webflow'], 'name': 'Webflow'},
    'notion': {'patterns': ['notion'], 'name': 'Notion'},
    'typeform': {'patterns': ['typeform'], 'name': 'Typeform'},
    'mailgun': {'patterns': ['mailgun'], 'name': 'Mailgun'},
    'sendgrid': {'patterns': ['sendgrid'], 'name': 'SendGrid'},
    'postmark': {'patterns': ['postmark'], 'name': 'Postmark'},
    'ses': {'patterns': ['ses'], 'name': 'Amazon SES'},
    'twilio': {'patterns': ['twilio'], 'name': 'Twilio'},
    'stripe': {'patterns': ['stripe'], 'name': 'Stripe'},
    'paypal': {'patterns': ['paypal'], 'name': 'PayPal'},
    'tilda': {'patterns': ['tilda'], 'name': 'Tilda Publishing JSC'},
    'hetzner': {'patterns': ['hetzner', 'stub-116-202slash15'], 'name': 'Hetzner Online GmbH'},
    'netlify': {'patterns': ['netlify'], 'name': 'Netlify'},
    'vercel': {'patterns': ['vercel'], 'name': 'Vercel'},
    'heroku': {'patterns': ['heroku'], 'name': 'Heroku'},
    'render': {'patterns': ['render'], 'name': 'Render.com'},
    'fly': {'patterns': ['fly'], 'name': 'Fly.io'},
    'railway': {'patterns': ['railway'], 'name': 'Railway.app'},
    'begin': {'patterns': ['begin'], 'name': 'Begin.app'},
    'supabase': {'patterns': ['supabase'], 'name': 'Supabase'},
    'planetscale': {'patterns': ['planetscale'], 'name': 'PlanetScale'},
    'neon': {'patterns': ['neon'], 'name': 'Neon (PostgreSQL)'},
    'upstash': {'patterns': ['upstash'], 'name': 'Upstash (Redis)'},
}

SERVICE_PATTERNS = [
    (r'\b(mail|webmail|smtp|pop|imap|exchange|autodiscover|mx|gmail|gmr-smtp-in|aspmx)\b', 'Почтовый сервис'),
    (r'\b(talkgadget|mtalk|client-channel)\b', 'Клиентский канал/Чат'),
    (r'\b(cs|cybersec|sec)\b|vpn', 'Безопасность/VPN'),
    (r'\b(drive|docs?|sheets|slides|gdocs|gdrive|ftp)\b', 'Облачные документы/Файловое хранилище/FTP'),
    (r'\b(old|legacy|archived|deprecated)\b', 'Устаревшая версия/Редирект'),
    (r'\b(new|next|future|upcoming)\b', 'Новая версия / Анонс'),
    (r'^old\.', 'Поддомен: устаревшая версия'),
    (r'^new\.', 'Поддомен: новая версия'),
    (r'\b(photos|images?|gallery|pics)\b', 'Фотохранилище'),
    (r'\b(video|videos|upload\.video)\b', 'Видеохранилище/YouTube'),
    (r'\b(storage|bucket|file|files)\b', 'Облачное хранилище'),
    (r'\b(search|cse|googlebot|crawler|indexer)\b', 'Поисковый сервис'),
    (r'\b(dev|development|staging|test|demo|qa|sandbox|mock|canary|beta|alpha|trial)\b', 'Тестовая среда/Разработка'),
    (r'\b(corp|internal|intra|private)\b', 'Внутренняя корпоративная сеть'),
    (r'\b(ext|external)\b', 'Внешний сервис/API'),
    (r'\b(git|svn|repo|code)\b', 'Система контроля версий'),
    (r'\b(proxy|proxyconfig|loadbalancer|lb)\b', 'Прокси/Балансировщик'),
    (r'\b(dns|acme|ns[0-9]*|resolve)\b', 'DNS/Управление доменами'),
    (r'\b(api|graphql|gateway|microservice|backend|worker|cron|jobs|event|callback|notify|push|ws|sse)\b', 'API/Фоновые сервисы'),
    (r'\b(portal[0-9]*|bitrix|intranet|cabinet|staff|employee|my|office|work/lkadmin|dashboard|control|console|settings|prefs|profile|login|account)\b', 'Панель управления/Пользовательский портал'),
    (r'\b(log|logs|error|debug|trace|monitor|status|metrics|telemetry|ping)\b', 'Мониторинг/Логирование'),
    (r'\b(auth|oauth|sso|idp|signin|register|signup|verify)\b', 'Аутентификация'),
    (r'\b(shop|store|checkout|invoice|payments?|billing|stripe|paypal|shopify)\b', 'Платежи/Магазин'),
    (r'\b(form|forms|quiz|poll|survey|typeform|jotform)\b', 'Формы'),
    (r'\b(blog|news|community|forum|social|plus)\b', 'Контент/Сообщество'),
    (r'\b(download|setup|install|update|upgrade|upload)\b', 'Установка/Обновление/Загрузка'),
    (r'\b(ai|ml|gpt|chatbot|assistant|textai|gemini)\b', 'AI/Машинное обучение'),
    (r'\b(map|maps|geo|location|gps)\b', 'Геолокация'),
    (r'\b(translate|scholar|books|patents|flights|shopping|finance|wallet)\b', 'Google-сервисы'),
    (r'\b(youtube|music|play|fonts|webstore|chrome|android|firebase)\b', 'Google-сервисы'),
    (r'\b(analytics|tagmanager|adwords|ads|pagead|doubleclick|wide|audioads)\b', 'Реклама/Аналитика'),
    (r'\b(cdn|edge|cloudfront|akamai|fastly|gstatic|ggpht|static|assets)\b', 'CDN/Статические ресурсы'),
    (r'\b(docs?|documentation|help|support|contact|about|privacy|terms|policy|legal|tos|kb)\b', 'Информация/Документация/Поддержка'),
    (r'^www\.[^\.]+\.[^\.]+$', 'Основной сайт'), 
    (r'^[^\.]+\.[^\.]+$', 'Основной сайт'),
    (r'\b(mail|email|newsletter|subscribe)\b', 'Рассылка/Email-маркетинг'),
    (r'\b(crm|sales|support|zendesk|helpdesk)\b', 'CRM / Поддержка'),
    (r'\b(db|database|sql|redis|mongo|postgres|mysql|clickhouse)\b', 'База данных'),
    (r'\b(cache|memcached|varnish)\b', 'Кэширующий сервис'),
    (r'\b(cms|squarespace|wix|wordpress|ghost|notion|tilda|webflow)\b', 'Готовое решение / CMS'),
    (r'\b(aws|amazon|ec2|s3|cloudfront|lambda|route53)\b', 'AWS'),
    (r'\b(azure|trafficmanager|azurewebsites|blob\.core)\b', 'Azure'),
    (r'\b(gcp|google|firebaseapp|appspot)\b', 'Google Cloud'),
    (r'\b(cloudflare)\b', 'Cloudflare'),
    (r'\b(akamai)\b', 'Akamai'),
    (r'\b(fastly)\b', 'Fastly'),
]

@lru_cache(maxsize=10000)
def resolve_ip_and_cname(subdomain):
    try:
        lines = subprocess.run(["dig", "+short", subdomain], capture_output=True, text=True, timeout=10).stdout.strip().splitlines()
        ips = list({l for l in lines if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", l)})
        cnames = list({l.rstrip(".") for l in lines if "." in l and not l.startswith("dig")})
        return ips, cnames
    except: 
        return [], []

@lru_cache(maxsize=1000)
def get_whois_text(ip):
    try:
        result = subprocess.run(["whois", ip], capture_output=True, text=True, timeout=15)
        txt = result.stdout
        lower_txt = txt.lower()
        if re.search(r"orgname:\s*ripe\s+network\s+coordination\s+centre", lower_txt):
            r2 = subprocess.run(["whois", "-h", "whois.ripe.net", ip], capture_output=True, text=True, timeout=15)
            if r2.returncode == 0:
                return r2.stdout.lower()
        elif "refer:" in lower_txt:
            ref = re.search(r"refer:\s*(.+)", lower_txt)
            if ref:
                r2 = subprocess.run(["whois", "-h", ref.group(1).strip(), ip], capture_output=True, text=True, timeout=15)
                txt += " " + r2.stdout.lower()
            return txt.lower()
        return lower_txt
    except: 
        return ""

def is_private_ip(ip):
    return bool(re.match(r"^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.)", ip))

def classify_purpose(subdomain):
    sub = subdomain.lower()
    for pattern, desc in SERVICE_PATTERNS:
        if re.search(pattern, sub):
            return desc
    return "Общий сервис"

def classify_owner(ip, cnames):
    if is_private_ip(ip): 
        return "Private IP"
    txt = get_whois_text(ip)
    for pat in [r"org[\s-]*name:\s*([^\r\n]+)", r"organization:\s*([^\r\n]+)", r"registrant\s+organization:\s*([^\r\n]+)", r"registrant\s+org:\s*([^\r\n]+)", r"netname:\s*([^\r\n]+)", r"descr:\s*([^\r\n]+)"]:
        m = re.search(pat, txt, re.I)
        if m:
            org = re.sub(r"\s+", " ", m.group(1).strip(" ."))
            if org and org not in ["NA", "REDACTED", "None", ""]:
                org_low = re.sub(r"[^a-z0-9]", "", org.lower())
                for entry in VENDOR_RULES.values():
                    for k in entry['patterns']:
                        if re.sub(r"[^a-z0-9]", "", k) in org_low:
                            return entry['name']
                return org
    cname_text = " ".join(cnames).lower()
    for entry in VENDOR_RULES.values():
        for k in entry['patterns']:
            if k in cname_text or k in txt:
                return entry['name']
    match_obj = re.search(r"originas:\s*as(\d+)", txt, re.I)
    return f"AS{match_obj.group(1)}" if match_obj else "Неизвестно"

def hackertarget_subdomains(domain):
    print(f"[*] Запрашиваем данные с hackertarget.com для: {domain}")
    url = f"https://api.hackertarget.com/hostsearch/?q={domain}"
    try:
        response = requests.get(url, timeout=15)
        if response.status_code != 200:
            return []
        lines = response.text.strip().splitlines()
        subdomains = set()
        for line in lines:
            if "," not in line:
                continue
            parts = line.split(",", 1)
            if len(parts) < 2:
                continue
            sub = parts[0].strip().lower()
            if not sub.endswith(f".{domain}"):
                continue
            subdomains.add(sub)
        return sorted(subdomains)
    except Exception:
        return []

def get_subfinder_path():
    path = shutil.which("subfinder")
    if path:
        return path
    tools_dir = Path("tools")
    tools_dir.mkdir(exist_ok=True)
    local_path = tools_dir / ("subfinder.exe" if platform.system() == "Windows" else "subfinder")
    if local_path.exists():
        return str(local_path)
    print("[INFO] Утилита subfinder не найдена в системе. Попытка автоматической загрузки...")
    try:
        sys_os = platform.system().lower()
        arch = platform.machine().lower()
        if sys_os == "darwin":
            os_name = "macOS"
            arch = "arm64" if arch == "arm64" else "amd64"
        elif sys_os == "linux":
            os_name = "linux"
            arch = "arm64" if arch in ["aarch64", "arm64"] else "amd64"
        elif sys_os == "windows":
            os_name = "windows"
            arch = "amd64"
        else:
            raise Exception(f"Неподдерживаемая ОС: {sys_os}")
        asset_name = f"subfinder_{os_name}_{arch}.zip"
        api_url = "https://api.github.com/repos/projectdiscovery/subfinder/releases/latest"
        req = Request(api_url, headers={'User-Agent': 'Mozilla/5.0'})
        with urlopen(req) as response:
            release_data = json.load(response)
        asset_url = None
        for asset in release_data.get("assets", []):
            if asset["name"] == asset_name:
                asset_url = asset["browser_download_url"]
                break
        if not asset_url:
            raise Exception(f"Не найден релиз для {asset_name}")
        print(f"[INFO] Загрузка {asset_name}...")
        zip_path = tools_dir / asset_name
        urlretrieve = __import__('urllib.request').urlretrieve
        urlretrieve(asset_url, zip_path)
        extracted_name = None
        with zipfile.ZipFile(zip_path, 'r') as zip_ref:
            for file_info in zip_ref.infolist():
                if file_info.filename.endswith("subfinder") or file_info.filename.endswith("subfinder.exe"):
                    zip_ref.extract(file_info, tools_dir)
                    extracted_name = file_info.filename
                    break
        if not extracted_name:
            raise Exception("Бинарный файл не найден в архиве")
        extracted_path = tools_dir / extracted_name
        if extracted_path != local_path:
            shutil.move(extracted_path, local_path)
        zip_path.unlink(missing_ok=True)
        if sys_os != "windows":
            os.chmod(local_path, 0o755)
        print(f"[✓] subfinder успешно загружен в {local_path}")
        return str(local_path)
    except Exception as e:
        print(f"[!] Не удалось автоматически загрузить subfinder: {e}")
        print("[!] РЕКОМЕНДАЦИЯ: Установите его через менеджер пакетов (например, 'sudo apt install subfinder' в Kali Linux).")
        return None

def run_subfinder(domain):
    subfinder_path = get_subfinder_path()
    if not subfinder_path:
        return []
    print(f"[*] Запуск subfinder для: {domain}")
    try:
        result = subprocess.run([subfinder_path, "-d", domain, "-silent", "-timeout", "30"], capture_output=True, text=True, timeout=120)
        if result.returncode == 0:
            subs = set(line.strip().lower() for line in result.stdout.splitlines() if line.strip())
            return sorted(subs)
        else:
            return []
    except Exception:
        return []

def get_subdomains(domain):
    all_subs = set()
    cache_file = CACHE_DIR / f"crtsh_{domain}.json"
    
    print(f"[*] Запрашиваем данные с crt.sh для: {domain}")
    if cache_file.exists():
        try:
            with open(cache_file, "r", encoding="utf-8") as f:
                data = json.load(f)
                crtsh_subs = {sub.replace("*.", "").strip() for item in data if (name := item.get("name_value")) and name.endswith(f".{domain}") for sub in name.strip().lower().splitlines() if sub.endswith(f".{domain}")}
                all_subs.update(crtsh_subs)
        except Exception:
            cache_file.unlink(missing_ok=True)
            
    if not cache_file.exists() or len(all_subs) == 0:
        max_retries = 3
        base_delay = 2
        for attempt in range(max_retries):
            try:
                r = requests.get(f"https://crt.sh/?q=%25.{domain}&output=json", headers={"User-Agent": "Mozilla/5.0"}, timeout=30)
                if r.status_code == 503:
                    time.sleep(base_delay * (2 ** attempt))
                    continue
                if r.status_code != 200:
                    break
                data = r.json()
                with open(cache_file, "w", encoding="utf-8") as f:
                    json.dump(data, f, ensure_ascii=False, indent=2)
                crtsh_subs = {sub.replace("*.", "").strip() for item in data if (name := item.get("name_value")) and name.endswith(f".{domain}") for sub in name.strip().lower().splitlines() if sub.endswith(f".{domain}")}
                all_subs.update(crtsh_subs)
                break
            except Exception:
                time.sleep(base_delay * (2 ** attempt))
                
    ht_subs = hackertarget_subdomains(domain)
    all_subs.update(ht_subs)
    
    sf_subs = run_subfinder(domain)
    all_subs.update(sf_subs)
    
    return sorted(all_subs)

def process_subdomain(sub, domain):
    time.sleep(uniform(MIN_TIMEOUT, MAX_TIMEOUT))
    ips, cnames = resolve_ip_and_cname(sub)
    results = []
    for ip in ips:
        owner = classify_owner(ip, cnames)
        purpose = "Внутренний сервис (VPC/VNet)" if is_private_ip(ip) else classify_purpose(sub)
        print(f"{sub} | {ip} | {owner} | {purpose}")
        results.append((sub, ip, owner, purpose))
    return results

def get_safe_filename(target, suffix):
    if target.endswith('.txt'):
        safe = Path(target).stem
    else:
        safe = target.replace('*', '').replace('/', '').replace('?', '').replace(':', '_').strip('.')
    if not safe:
        safe = "target"
    return f"{safe}_{suffix}.txt"

def save_list_to_file(items, target, suffix, output_dir):
    if not items:
        return None
    filename = get_safe_filename(target, suffix)
    filepath = output_dir / filename
    with open(filepath, 'w', encoding='utf-8') as f:
        for item in sorted(items):
            f.write(str(item) + '\n')
    return filepath

def search_wayback_machine(target, output_dir):
    print(f"\n[+] ЦЕЛЬ: *.{target}/* (Wayback Machine)")
    wayback_url = "http://web.archive.org/cdx/search/cdx"
    params = {
        "url": f"*.{target}/*",
        "output": "json",
        "collapse": "urlkey",
        "limit": 1000
    }
    target_found_urls = set()
    max_retries = 3
    
    for attempt in range(max_retries):
        try:
            time.sleep(uniform(1.5, 3.5))
            resp = requests.get(wayback_url, params=params, timeout=60)
            
            if resp.status_code == 200:
                data = resp.json()
                if len(data) > 1:
                    urls = [item[2] for item in data[1:]]
                    displayed_count = 0
                    for url in urls:
                        if url and url not in target_found_urls:
                            target_found_urls.add(url)
                            displayed_count += 1
                            if displayed_count <= 5:
                                print(f"       -> {url}")
                    
                    print(f"[SCAN] Wayback Machine | Найдено уникальных URL: {len(target_found_urls)}")
                    if len(target_found_urls) > 5:
                        print(f"       ... (первые 5 показаны выше)")
                        
                    filepath = save_list_to_file(target_found_urls, target, "crawl", output_dir)
                    if filepath:
                        print(f"[SAVE] Резервный источник (Wayback): сохранено в {filepath}")
                    return target_found_urls
                else:
                    print("[INFO] Wayback Machine: записей не найдено.")
                    return set()
            elif resp.status_code == 429:
                print(f"[!] Wayback Machine: превышен лимит запросов (429). Ожидание 30 сек...")
                time.sleep(30)
                continue
            else:
                print(f"[!] Wayback Machine вернул статус {resp.status_code}")
                return set()
                
        except (requests.exceptions.ConnectionError, requests.exceptions.ReadTimeout, requests.exceptions.ChunkedEncodingError):
            if attempt < max_retries - 1:
                wait_time = (attempt + 1) * 15
                print(f"[!] Ошибка соединения с Wayback Machine. Повторная попытка через {wait_time} сек...")
                time.sleep(wait_time)
            else:
                print(f"[!] Не удалось получить данные из Wayback Machine для {target} после {max_retries} попыток.")
                return set()
        except Exception as e:
            print(f"[!] Неожиданная ошибка Wayback Machine: {e}")
            return set()

def search_common_crawl(targets, output_dir):
    print("--- Поиск в Common Crawl (Safe Mode) ---")
    collinfo_url = "https://index.commoncrawl.org/collinfo.json"
    
    indices = None
    max_retries = 3
    
    for attempt in range(max_retries):
        try:
            time.sleep(uniform(1.5, 3.0))
            resp = requests.get(collinfo_url, timeout=60)
            resp.raise_for_status()
            indices = resp.json()
            print(f"[INFO] Найдено {len(indices)} индексов для проверки\n")
            break
        except (requests.exceptions.ConnectionError, requests.exceptions.ChunkedEncodingError, requests.exceptions.ReadTimeout):
            if attempt < max_retries - 1:
                wait_time = (attempt + 1) * 15
                print(f"[!] Ошибка соединения. Повторная попытка через {wait_time} сек...")
                time.sleep(wait_time)
            else:
                print("\n[!] ВНИМАНИЕ: Ваш IP-адрес мог быть временно заблокирован Common Crawl (Rate Limiting).")
                print("[!] Переключение на резервный источник: Wayback Machine...\n")
                for target in targets:
                    search_wayback_machine(target, output_dir)
                    time.sleep(uniform(3.0, 6.0))
                return
        except Exception:
            return

    if not indices:
        return

    for target in targets:
        if '*' not in target and '?' not in target:
            target_pattern = f"*.{target}/*"
        else:
            target_pattern = target
            
        print(f"\n[+] ЦЕЛЬ: {target_pattern}")
        target_found_urls = set()
        
        try:
            for idx_info in indices:
                idx_id = idx_info.get('id', 'unknown')
                cdx_api = idx_info.get('cdx-api', '')
                
                if not cdx_api:
                    continue
                    
                params = {
                    "url": target_pattern,
                    "output": "json",
                    "limit": 100
                }
                
                full_url = f"{cdx_api}?{urlencode(params)}"
                print(f"[SCAN] Индекс: {idx_id}", end="\r")
                
                try:
                    resp = requests.get(full_url, timeout=60)
                    if resp.status_code == 200:
                        lines = resp.text.strip().split('\n')
                        valid_lines = [l for l in lines if l.strip()]
                        
                        if valid_lines:
                            new_in_index = 0
                            for line in valid_lines:
                                try:
                                    data = json.loads(line)
                                    url = data.get('url', '')
                                    if url and url not in target_found_urls:
                                        target_found_urls.add(url)
                                        new_in_index += 1
                                        if new_in_index <= 5:
                                            print(f"       -> {url}")
                                except json.JSONDecodeError:
                                    pass
                            
                            print(f"[SCAN] Индекс: {idx_id} | Найдено уникальных в индексе: {new_in_index}")
                            if new_in_index > 5:
                                print(f"       ... (первые 5 показаны выше)")
                        else:
                            print(f"[SCAN] Индекс: {idx_id} | Пусто")
                    elif resp.status_code == 404:
                        print(f"[SCAN] Индекс: {idx_id} | Нет данных (404)")
                    else:
                        print(f"[SCAN] Индекс: {idx_id} | Ошибка {resp.status_code}")
                        
                except KeyboardInterrupt:
                    print("\n\n[STOP] Сканирование прервано пользователем.")
                    filepath = save_list_to_file(target_found_urls, target, "crawl", output_dir)
                    if filepath:
                        print(f"[SAVE] Промежуточные данные сохранены в {filepath}")
                    sys.exit(0)
                except Exception:
                    print(f"\n[SCAN] Индекс: {idx_id} | Ошибка соединения")
            
            filepath = save_list_to_file(target_found_urls, target, "crawl", output_dir)
            print(f"\n{'='*60}")
            print(f"[RESULT] Для цели '{target}' найдено уникальных URL: {len(target_found_urls)}")
            if filepath:
                print(f"[SAVE] Сохранено в {filepath}")
            else:
                print("[INFO] Ничего не найдено.")

        except KeyboardInterrupt:
            print("\n\n[STOP] Работа прервана пользователем.")
            filepath = save_list_to_file(target_found_urls, target, "crawl", output_dir)
            if filepath:
                print(f"[SAVE] Промежуточные данные сохранены в {filepath}")
            sys.exit(0)
        except Exception:
            filepath = save_list_to_file(target_found_urls, target, "crawl", output_dir)
            if filepath:
                print(f"[SAVE] Доступные данные сохранены в {filepath}")

def run_subdomain_recon(domain, save_mode, output_dir):
    print(f"[*] Поиск поддоменов для: {domain}")
    subdomains = get_subdomains(domain)
    if not subdomains:
        print("[!] Поддомены не найдены.")
        return
    
    if domain not in subdomains:
        subdomains.append(domain)
    subdomains = sorted(set(subdomains))
    
    all_results = []
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            for res_list in ex.map(lambda s: process_subdomain(s, domain), subdomains):
                all_results.extend(res_list)
    except KeyboardInterrupt:
        print("\n[STOP] Резолвинг прерван пользователем.")
        
    if not all_results:
        print("[!] Не удалось получить ни одной записи с IP-адресом.")
        return
    
    unique_subdomains = set(r[0] for r in all_results if r[0])
    unique_ips = set(r[1] for r in all_results if r[1])
    
    if save_mode in ["all", "subdomains"]:
        filepath = save_list_to_file(unique_subdomains, domain, "subdomains", output_dir)
        if filepath:
            print(f"[✓] Чистый список поддоменов сохранён: {filepath}")
            
    if save_mode in ["all", "ips"]:
        filepath = save_list_to_file(unique_ips, domain, "ips", output_dir)
        if filepath:
            print(f"[✓] Чистый список IP сохранён: {filepath}")
            
    if save_mode in ["all", "report"]:
        report_filename = get_safe_filename(domain, "origin_report")
        report_filepath = output_dir / report_filename
        try:
            with open(report_filepath, "w", encoding="utf-8") as f:
                f.write(f"Отчёт по серверам для: {domain}\n")
                f.write(f"Время создания: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"Найдено записей: {len(all_results)}\n")
                for sub, ip, owner, purpose in sorted(all_results):
                    f.write(f"{sub} | {ip} | {owner} | {purpose}\n")
            print(f"[✓] Подробный отчёт сохранён: {report_filepath}")
        except Exception:
            print(f"[!] Не удалось сохранить файл отчёта")

def main():
    parser = argparse.ArgumentParser(
        description="SubRecon - поиск по открытым источникам: поддомены, инфраструктура, Common Crawl и WebArchive",
        usage="%(prog)s [домен | файл | каталог] [--mode all|subdomains|crawl] [--save all|subdomains|ips|report]"
    )
    parser.add_argument("target", nargs="?", help="Домен, файл с целями или существующий каталог")
    parser.add_argument("--mode", choices=["all", "subdomains", "crawl"], default="all", help="Режим работы")
    parser.add_argument("--save", choices=["all", "subdomains", "ips", "report"], default="all", 
                        help="Что сохранять после резолвинга")
    args = parser.parse_args()

    if not args.target:
        parser.print_help()
        sys.exit(1)

    target_input = args.target.strip()
    targets = []
    output_dir = None

    if os.path.isdir(target_input):
        domain_from_dir = os.path.basename(os.path.normpath(target_input))
        targets = [domain_from_dir]
        output_dir = Path(target_input)
    elif os.path.isfile(target_input):
        try:
            with open(target_input, "r", encoding="utf-8") as f:
                targets = [line.strip().lower() for line in f if line.strip() and "." in line]
            if not targets:
                sys.exit(1)
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            base_name = Path(target_input).stem
            output_dir = Path(f"{base_name}_list_{timestamp}")
            output_dir.mkdir(exist_ok=True)
        except Exception:
            sys.exit(1)
    else:
        if not re.match(r"^[a-z0-9][a-z0-9\-\.]*\.[a-z]{2,}$", target_input):
            print(f"[!] Неверный формат: '{target_input}' не похож на домен.")
            sys.exit(1)
        targets = [target_input]
        safe_name = target_input.replace('*', '').replace('/', '').replace('?', '').replace(':', '_').strip('.')
        output_dir = Path(safe_name if safe_name else "target")
        output_dir.mkdir(exist_ok=True)

    print(f"[INFO] Загружено целей: {len(targets)}")
    print(f"[INFO] Результаты будут сохранены в папку: {output_dir}/")

    try:
        if args.mode in ["all", "subdomains"]:
            print("\n" + "="*60)
            print(" ЗАПУСК МОДУЛЯ: ПОИСК ПОДДОМЕНОВ И ИНФРАСТРУКТУРЫ")
            print("="*60)
            for t in targets:
                run_subdomain_recon(t, save_mode=args.save, output_dir=output_dir)

        if args.mode in ["all", "crawl"]:
            print("\n" + "="*60)
            print(" ЗАПУСК МОДУЛЯ: ПОИСК В COMMON CRAWL")
            print("="*60)
            search_common_crawl(targets, output_dir=output_dir)
            
    except KeyboardInterrupt:
        print(f"\n[STOP] Работа SubRecon прервана пользователем.")
        print(f"[INFO] Все собранные данные сохранены в папке: {output_dir}/")
        sys.exit(0)

if __name__ == "__main__":
    main()
