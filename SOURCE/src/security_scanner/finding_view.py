"""Read-only enrichment. Review annotations are deliberately separate from scan history."""
import re,json,os,tempfile,threading
from pathlib import Path
from .project_identity import finding_key as legacy_key
from .redaction import redact_text

def relative_path(f, workspace=""):
    path=str(f.get("file_path") or "").replace(chr(92),"/")
    prefix=str(workspace).replace(chr(92),"/").rstrip("/")+"/"
    return path[len(prefix):] if workspace and path.startswith(prefix) else path.removeprefix("./")

def category(f,workspace=""):
    value=relative_path(f,workspace)
    if not value or value.startswith("/") or re.match(r"^[A-Za-z]:/",value):return "unknown"
    segments=value.lower().split("/")
    name=segments[-1]
    if (".github" in segments and "workflows" in segments) or name in {".gitlab-ci.yml","jenkinsfile","azure-pipelines.yml"}:return "ci"
    if any(p in {"test","tests","testing","__tests__","spec","specs","fixtures","testdata","test-data","mock","mocks"} for p in segments) or re.search(r"(^test_|_test\.|\.test\.|\.spec\.|^test[^a-z])",name):return "test"
    if any(p in {"example","examples","sample","samples","demo"} for p in segments):return "example"
    if any(p in {"docs","documentation"} for p in segments) or name.endswith((".md",".rst",".adoc")):return "documentation"
    if any(p in {"vendor","vendors","vendored","third_party","third-party","node_modules","bower_components"} for p in segments):return "third_party"
    if name in {"dockerfile","containerfile","compose.yml","compose.yaml","docker-compose.yml","docker-compose.yaml"} or name.startswith(("dockerfile.","containerfile.")) or name.endswith((".tf",".tfvars",".service",".timer")) or any(p in {"deploy","deployment","k8s","helm","terraform","ansible"} for p in segments):return "deployment"
    return "production_candidate"

_SEV={"CRITICAL","HIGH","MEDIUM","LOW","INFO"}
_HARDENING={
    "zizmor":{"unpinned-uses","artipacked","excessive-permissions","template-injection-unused-context"},
    "hadolint":{"DL3007","DL3008","DL3015"},
    "checkov":{"CKV_DOCKER_2","CKV_DOCKER_3","CKV_DOCKER_5","CKV_DOCKER_7","CKV2_GHA_1"},
}
_BUGS={"shellcheck":{"SC2077","SC2164","SC2337"},"actionlint":{"syntax-check","expression"}}
_SCA={"trivy","pip_audit","osv","retire"}
_REASON={
"candidate":("Motor riski korundu; erişilebilirlik ve etki doğrulanmadı.","Engine severity retained; reachability and impact are unverified."),
"advisory":("Bilinen güvenlik duyurusu; etkilenen bileşen sürümünü, kullanım bağlamını ve düzeltilmiş sürümü doğrulayın.","Known security advisory; verify the affected component version, usage context and fixed version."),
"hardening":("Kural bir yapılandırma veya sertleştirme eksikliğini bildiriyor; sömürü kanıtı değil.","The rule flags a configuration or hardening issue, not evidence of exploitation."),
"bug":("Bu kural güvenlik açığı yerine yazılım davranışı veya doğruluğuyla ilgili; öncelik en fazla orta.","This rule concerns software behavior or correctness, not a vulnerability; priority is capped at medium."),
"info":("Motor bilgilendirme düzeyi bildirdi; uygulama yükseltmedi.","The engine reported an informational finding; the app did not elevate it."),
}
def classify(f,lang):
    severity=str(f.get("severity") or "INFO").upper()
    if severity not in _SEV:severity="INFO"
    tools=set(str(f.get("tool") or "").split(","))
    rule=str(f.get("rule_id") or "")
    cves=[r["id"] for r in references(f) if r["id"].startswith("CVE-")]
    if tools&_SCA and (cves or re.match(r"^(GHSA-|PYSEC-|OSV-|CVE-)",rule,re.I)):reason,kind="advisory","vulnerability"
    elif tools and all(rule in _HARDENING.get(t,()) for t in tools):reason,kind="hardening","hardening"
    elif tools and all(rule in _BUGS.get(t,()) for t in tools):reason,kind="bug","software_bug"
    elif severity=="INFO":reason,kind="info","information"
    else:reason,kind="candidate","potential_risk"
    assessed="MEDIUM" if reason=="bug" and severity in {"HIGH","CRITICAL"} else severity
    return {"engine_severity":severity,"assessed_severity":assessed,"finding_kind":kind,"risk_reason":_REASON[reason][lang=="en"]}

CONTEXT_ASSESSMENTS = {
    "real_security_risk": ("Gerçek güvenlik riski", "Real security risk"),
    "security_hardening": ("Güvenlik sertleştirme önerisi", "Security hardening"),
    "code_quality": ("Kod kalitesi", "Code quality"),
    "test_code": ("Test kodu", "Test code"),
    "ci_cd": ("CI/CD", "CI/CD"),
    "deployment_config": ("Dağıtım yapılandırması", "Deployment configuration"),
    "unclassified": ("Sınıflandırılmadı", "Unclassified"),
}

_SECURITY_WORDS = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?key|auth|login|permission|admin|"
    r"privilege|access|owner|user|role|is_admin|is_superuser|tls|ssl|cert|signature|"
    r"credential|session|csrf|xss|sanitize|escape|encrypt|decrypt|verify)\b"
)


def context_assessment(f, category_value=None, lang="tr"):
    """Separate contextual assessment; never changes engine severity or evidence.

    B101 asserts in tests are normal test assertions; production asserts are
    normally code-quality/invariant checks unless the guarded expression is a
    security control.  Zizmor workflow findings stay visible as CI/CD supply
    chain hardening or real risks and are never auto-labelled false positives.
    """
    cat = category_value or category(f)
    tool = str(f.get("tool") or "")
    tool_set = {part.strip() for part in tool.split(",") if part.strip()}
    rule = str(f.get("rule_id") or "")
    sev = str(f.get("severity") or "INFO").upper()
    text = " ".join(str(f.get(k) or "") for k in ("title", "description", "redacted_evidence"))
    key, tr_note, en_note = "unclassified", "", ""

    if cat == "test":
        key = "test_code"
        if rule in {"B101", "assert_used"}:
            tr_note = "Test kodunda normal assert kullanımı; motor düşük riskini korudu, yanlış pozitif ilan edilmedi."
            en_note = "Normal assert usage in test code; engine severity retained, not auto-labelled false positive."
        else:
            tr_note = "Bulgu test kodunda; test deseni veya test kalitesi olabilir, bağlamı doğrulayın."
            en_note = "Finding is in test code; it may be a test pattern or test-quality issue, verify context."
    elif cat == "ci" and "zizmor" in tool_set:
        workflow_notes = {
            "unpinned-uses": (
                "CI/CD tedarik zinciri sertleştirmesi; Action'lar tam commit SHA'sına sabitlenmemiş, değiştirilebilir bağımlılık riski taşıyabilir.",
                "CI/CD supply-chain hardening; actions are not pinned to full commit SHAs and may carry mutable dependency risk.",
            ),
            "excessive-permissions": (
                "CI/CD tedarik zinciri sertleştirmesi; iş akışı token izinleri gereğinden geniş olabilir, en az yetki ilkesini doğrulayın.",
                "CI/CD supply-chain hardening; workflow token permissions may be broader than required, verify least privilege.",
            ),
            "artipacked": (
                "CI/CD tedarik zinciri sertleştirmesi; checkout sonrası kalıcı kimlik bilgileri artifact'lere sızabilir.",
                "CI/CD supply-chain hardening; persisted checkout credentials may leak into artifacts.",
            ),
            "template-injection": (
                "CI/CD tedarik zinciri sertleştirmesi; güvenilmeyen bağlam ifadeleri komut veya şablon enjeksiyonuna yol açabilir.",
                "CI/CD supply-chain hardening; untrusted context expressions may lead to command or template injection.",
            ),
        }
        if rule == "dangerous-triggers":
            key = "real_security_risk"
            tr_note = "CI/CD iş akışı tetikleyicisi güvenlik açısından riskli (ör. workflow_run); doğrulanması gerekir."
            en_note = "CI/CD workflow trigger is security-sensitive (e.g. workflow_run) and requires verification."
        elif rule in workflow_notes:
            key = "security_hardening"
            tr_note, en_note = workflow_notes[rule]
        else:
            key = "ci_cd"
            tr_note = "CI/CD iş akışı bağlamında bulgu; etki ve erişilebilirliği iş akışına göre doğrulayın."
            en_note = "Finding in CI/CD workflow context; verify impact and reachability against the workflow."
    elif "checkov" in tool_set and rule in {"CKV2_GHA_1", "CKV_GHA_2"}:
        key = "ci_cd"
        tr_note = "CI/CD iş akışı izinleri veya komut güvenliği bağlamında bulgu; en az yetki ilkesini ve güvenilmeyen girdi kullanımını doğrulayın."
        en_note = "Finding in CI/CD workflow permissions or command-safety context; verify least privilege and untrusted input handling."
    elif cat == "deployment":
        key = "deployment_config"
        tr_note = "Dağıtım/kapsayıcı yapılandırması bağlamında bulgu; yapılandırma sertleştirmesi veya uyumluluk sorunu olabilir."
        en_note = "Finding in deployment/container configuration context; may be configuration hardening or compliance."
    elif rule in {"B105", "B106", "B107"}:
        key = "real_security_risk"
        tr_note = "Sabit kodlanmış parola/dize üretim kodunda; gerçek sır olup olmadığını doğrulayın."
        en_note = "Hardcoded password/string in production code; verify whether it is a real secret."
    elif rule in {"B101", "assert_used"}:
        if _SECURITY_WORDS.search(text):
            key = "real_security_risk"
            tr_note = "Üretim kodunda güvenlikle ilişkili assert; Python -O ile kaldırılabileceği için açık kontrol tercih edin."
            en_note = "Security-related assert in production code; prefer an explicit check because assert is removed with Python -O."
        else:
            key = "code_quality"
            tr_note = "Üretim kodunda yapılandırma/değişmez assert'i; olası kod kalitesi sorunu, güvenlik kontrolü değil."
            en_note = "Configuration/invariant assert in production code; likely code quality, not a security control."
    elif rule == "missing-user":
        key = "real_security_risk"
        tr_note = "Kimlik doğrulama kullanıcısı olmadan erişilebilir işleyici; erişim kontrolünü doğrulayın."
        en_note = "Handler reachable without an authenticated user; verify access control."
    elif (tool_set & _SCA) and (re.match(r"^(CVE-|GHSA-|PYSEC-|OSV-)", rule, re.I) or any(x["id"].startswith("CVE-") for x in references(f))):
        key = "real_security_risk"
        # The single advisory sentence is emitted via _REASON["advisory"] in risk_reason.
        tr_note, en_note = "", ""
    elif rule in {"SC2046", "SC2086", "SC2164", "SC2337", "SC1091"} or "shellcheck" in tool_set:
        key = "code_quality"
        tr_note = "Kabuk betiği doğruluğu/sağlamlığı bulgusu; bağlama göre güvenlik etkisi değişebilir."
        en_note = "Shell script correctness/robustness finding; security impact depends on context."
    elif "foxguard" in tool_set:
        if sev in {"CRITICAL", "HIGH"}:
            key = "real_security_risk"
            tr_note = "Foxguard taint/statik analiz bulgusu; veri akışını ve kaynak girdinin güvenilirliğini doğrulayın."
            en_note = "Foxguard taint/static analysis finding; verify the data flow and trustworthiness of the source input."
        else:
            key = "security_hardening"
            tr_note = "Foxguard statik analiz bulgusu; motor risk düzeyinden ayrı olarak bağlamı ve erişilebilirliği doğrulayın."
            en_note = "Foxguard static analysis finding; assess context and reachability separately from engine severity."
    elif sev in {"CRITICAL", "HIGH"}:
        key = "real_security_risk"
        tr_note = "Üretim adayı bağlamda yüksek/kritik motor bulgusu; erişilebilirlik ve etkiyi doğrulayın."
        en_note = "High/critical engine finding in production-candidate context; verify reachability and impact."
    else:
        key = "security_hardening" if cat == "production_candidate" else "code_quality"
        tr_note = "Bağlamsal değerlendirme motor risk düzeyinden ayrıdır; özgün kanıtı inceleyin."
        en_note = "Contextual assessment is separate from engine severity; review original evidence."

    labels = CONTEXT_ASSESSMENTS[key]
    return {
        "context_assessment": key,
        "context_assessment_label": labels[1] if lang == "en" else labels[0],
        "context_note": en_note if lang == "en" else tr_note,
    }

def issue_group(f, workspace=""):
    # Only group advisory hits in sibling copies of the same named, versioned JS artifact.
    # Exact matching advisory sets are required; neither collapsing records nor speculating versions.
    path=relative_path(f,workspace)
    base=re.sub(r"(?:\.min)?\.js(?:\.map)?$",".js",path,flags=re.I)
    refs=tuple(r["id"] for r in references(f) if r["id"].startswith("CVE-"))
    if re.search(r"\.js(?:\.map)?$",path,re.I) and refs and re.search(r"\d+\.\d+(?:\.\d+)?",base.rsplit("/",1)[-1]):
        return "asset:"+base+":"+",".join(refs)
    return "finding:"+str(f.get("id") or f.get("fingerprint") or exact_key(f,{"workspace_path":workspace}))

def finding_counts(scan,findings):
    from collections import Counter
    raw=scan.get("summary",{}).get("raw_findings")
    return {"raw":raw if raw is not None else len(findings),"unique":len(findings),
            "merged_removed":max(0,(raw if raw is not None else len(findings))-len(findings)),
            "groups":len({f["issue_group"] for f in findings}),
            "false_positives":sum(f["review"]["status"]=="false_positive" for f in findings),
            "pending":sum(f["review"]["status"] in {"unreviewed","needs_review"} for f in findings),
            "contexts":dict(Counter(f.get("context_assessment_label") or f.get("context_assessment","") for f in findings)),
            "assessed":dict(Counter(f["assessed_severity"] for f in findings))}

def exact_key(f,scan):
    old=legacy_key(f,scan)
    rule=f.get("rule_id") or ""
    # SCA needs a component identity; legacy schema embeds package/version in title/evidence.
    tool=f.get("tool","").split(",")[0]
    component=(f.get("title",""),f.get("redacted_evidence","")) if tool in {"trivy","pip_audit","osv","retire"} else ()
    return (rule,old[1],old[2],old[3],component)

def references(f):
    text=" ".join(str(f.get(k) or "") for k in ("rule_id","cwe","title","description"))
    cves=sorted(set(re.findall(r"\bCVE-\d{4}-\d{4,}\b",text,re.I)))
    cwes=sorted(set(re.findall(r"\bCWE-\d+\b",text,re.I)))
    return [{"id":x.upper(),"url":"https://www.cve.org/CVERecord?id="+x.upper()} for x in cves]+[{"id":x.upper(),"url":"https://cwe.mitre.org/data/definitions/"+x.split("-")[-1]+".html"} for x in cwes]
# Human-authored bilingual general guidance, never claim arbitrary engine text has been translated.
_GUIDE={
"CWE-798":("Sabit kodlanmış olası kimlik bilgisi","Potential hardcoded credential","Gerçek bir sırsa iptal edin ve yenileyin; kaynak koddan kaldırıp güvenli bir sır deposu kullanın.","If genuine, revoke and rotate it; remove it from source code and use a secure secret store."),
"CWE-79":("Olası siteler arası betik çalıştırma (XSS)","Potential cross-site scripting (XSS)","Çıktıyı bağlama uygun kaçışla koruyun; güvenilmeyen HTML'i doğrudan işlemeyin.","Apply context-appropriate output encoding; do not process raw untrusted HTML."),
"CWE-89":("Olası SQL enjeksiyonu","Potential SQL injection","Parametreli sorgu kullanın ve girdiyi doğrulayın.","Use parameterized queries and validate inputs."),
"CWE-22":("Olası yol geçişi","Potential path traversal","Girdiyi izinli dosya kökü ve yol doğrulamasıyla sınırlandırın.","Restrict input to approved roots and validate resolved paths."),
"CWE-78":("Olası işletim sistemi komut enjeksiyonu","Potential OS command injection","Shell yorumlamasından kaçının ve izinli argümanlar kullanın.","Avoid shell interpretation and use allowlisted arguments."),
"CWE-327":("Olası güvensiz kriptografi","Potential unsafe cryptography","Güncel, onaylı kriptografik algoritma ve kütüphaneler kullanın.","Use maintained cryptographic algorithms and libraries."),
"CWE-918":("Olası sunucu tarafı istek sahteciliği (SSRF)","Potential server-side request forgery (SSRF)","Hedefi izinli sunucularla sınırlandırın; URL yönlendirmelerini denetleyin.","Restrict destinations to approved hosts and validate redirects."),
"CWE-20":("Olası yetersiz girdi doğrulama","Potential improper input validation","Beklenen girdi tipini ve sınırlarını sunucuda doğrulayın.","Validate expected input types and bounds on the server."),
"CWE-95":("Olası kod enjeksiyonu (eval kullanımı)","Potential code injection (eval usage)","Dinamik kod değerlendirmeyi kaldırın; girdiyi katı bir izin listesine göre doğrulayın.","Remove dynamic code evaluation; validate input against a strict allowlist."),
"CWE-94":("Olası kod enjeksiyonu","Potential code injection","Kullanıcı girdisini kod olarak çalıştırmayın; güvenli ayrıştırıcılar ve izin listeleri kullanın.","Do not execute user input as code; use safe parsers and allowlists."),
"CWE-502":("Olası güvensiz serileştirme çözümlemesi","Potential insecure deserialization","Güvenilmeyen veriyi güvenli veri biçimleriyle ayrıştırın; tehlikeli serileştirme yüklerini reddedin.","Parse untrusted data with safe formats; reject unsafe serialized payloads."),
"unpinned-uses":("GitHub Action tam commit SHA'sına sabitlenmemiş.","GitHub Action is not pinned to a full commit SHA.","Action SHA değerini doğrulayın ve tam commit SHA ile sabitleyin.","Verify the Action SHA and pin the full commit SHA."),
"artipacked":("GitHub Actions kimlik bilgileri checkout sonrasında kalabilir.","GitHub Actions credentials may persist after checkout.","Gerekli değilse persist-credentials:false kullanın.","Use persist-credentials: false where credentials are not needed."),
"excessive-permissions":("Workflow izinleri gereğinden geniş olabilir.","Workflow permissions may be excessive.","İşin ihtiyaç duyduğu en az token yetkisini tanımlayın.","Grant only the token permissions required by the job."),
"template-injection":("GitHub Actions şablon enjeksiyonu riski.","GitHub Actions template injection risk.","Güvenilmeyen bağlam ifadelerini ortam değişkeni üzerinden aktarın.","Pass untrusted context values through environment variables."),
"dangerous-triggers":("Tehlikeli GitHub Actions tetikleyicisi.","Dangerous GitHub Actions trigger.","workflow_run gibi tetikleyicileri güvenilmeyen girdi ve yetki yükseltmesine karşı sıkılaştırın.","Harden workflow_run-like triggers against untrusted input and privilege escalation."),
"self-repository":("Workflow kendi deposu yerine harici depo bağlamı kullanıyor.","Workflow uses an external repository context instead of its own repository.","Kendi deposu için GitHub'ın özel self-repository sözdizimini kullanın ve bağlamı doğrulayın.","Use GitHub's dedicated self-repository syntax for the same repository and verify context."),
"cache-poisoning":("Workflow önbellek zehirlenmesine açık olabilir.","Workflow may be vulnerable to cache poisoning.","Önbellek anahtarlarını güvenilir girdilerle sınırlandırın; güvenilmeyen dallardan gelen önbelleği kullanmayın.","Scope cache keys to trusted inputs and do not consume caches from untrusted branches."),
"adhoc-packages":("Workflow doğrulanmamış geçici paketler kurabilir.","Workflow may install ad-hoc unverified packages.","Paketleri kilit dosyaları ve doğrulanmış sürümlerle kurun; çalışma zamanında rastgele paket indirmeyin.","Install packages from lockfiles and verified versions; do not download arbitrary packages at runtime."),
"archived-uses":("Workflow arşivlenmiş bir Action referansı kullanıyor.","Workflow references an archived Action.","Arşivlenmiş Action'ları bakımı sürdürülen tam commit SHA'sına sabitlenmiş alternatiflerle değiştirin.","Replace archived Actions with maintained alternatives pinned to a full commit SHA."),
"superfluous-actions":("Workflow gereksiz bir Action kullanıyor olabilir.","Workflow may use a superfluous Action.","Gerekli olmayan Action'ları kaldırın veya yerleşik GitHub adımlarını kullanın.","Remove unnecessary Actions or use built-in GitHub steps."),
"DL3002":("Son USER talimatı root olmamalı.","Last USER instruction should not be root.","Konteyner için ayrıcalıksız bir kullanıcı tanımlayın.","Define an unprivileged user for the container."),
"DL3003":("Dizin değiştirmek için WORKDIR kullanın.","Use WORKDIR to switch to a directory.","Dizin değiştirmek için RUN cd yerine WORKDIR kullanın.","Use WORKDIR instead of RUN cd to change directories."),
"DL3006":("İmaj etiketi belirtilmeden FROM kullanılmamalı.","Image tag should be explicit rather than implicit.","Temel imaj için açık bir sürüm etiketi veya digest belirtin.","Specify an explicit version tag or digest for the base image."),
"DL3007":("Docker imajı latest etiketi değişkendir.","Docker image latest tag is mutable.","Güvenilir bir sürüm veya digest ile sabitleyin.","Pin to a trusted version or digest."),
"DL3008":("apt paket sürümü sabitlenmemiş.","apt package version is not pinned.","Tekrarlanabilir güvenli paket sürümleri kullanın.","Use reproducible, maintained package versions."),
"DL3009":("apt paket listeleri kurulum sonrasında silinmiyor.","apt package lists are not removed after installation.","Kurulumdan sonra /var/lib/apt/lists dizinini temizleyin.","Clean /var/lib/apt/lists after installing packages."),
"DL3013":("pip paket sürümleri sabitlenmemiş.","pip package versions are not pinned.","pip paketlerini açık sürümlerle veya kilit dosyasıyla kurun.","Install pip packages with explicit versions or a lockfile."),
"DL3015":("Önerilen ek apt paketleri yüklenebilir.","apt may install additional recommended packages.","Gerekmedikçe --no-install-recommends kullanın.","Use --no-install-recommends when appropriate."),
"DL3016":("npm paket sürümleri sabitlenmemiş.","npm package versions are not pinned.","npm paketlerini açık sürümlerle veya kilit dosyasıyla kurun.","Install npm packages with explicit versions or a lockfile."),
"DL3018":("apk paket sürümleri sabitlenmemiş.","apk package versions are not pinned.","apk paketlerini açık sürümlerle kurun.","Install apk packages with explicit versions."),
"DL3020":("Dosya kopyalamak için ADD yerine COPY kullanın.","Use COPY instead of ADD for copying files.","Yerel dosyalar için ADD yerine COPY kullanın; ADD yalnız uzak kaynak veya otomatik açma gerektiğinde uygundur.","Use COPY instead of ADD for local files; reserve ADD for remote URLs or automatic extraction."),
"DL3025":("CMD veya ENTRYPOINT için JSON dizi biçimi kullanın.","Use JSON array form for CMD or ENTRYPOINT.","CMD ve ENTRYPOINT talimatlarını JSON dizi biçiminde yazın.","Write CMD and ENTRYPOINT instructions in JSON array form."),
"DL3026":("İmaj yalnız izinli kayıt defterlerinden çekilmeli.","Image should be pulled only from trusted registries.","FROM imajını onaylı bir kayıt defteriyle sınırlandırın.","Restrict FROM images to an approved registry."),
"DL3059":("Art arda birden fazla RUN talimatı var.","Multiple consecutive RUN instructions found.","İlgili RUN talimatlarını uygun bir katmanda birleştirin.","Consolidate related RUN instructions into an appropriate layer."),
"DL3066":("Sayısal olmayan kullanıcı kimliği ana makinede çözümlenemeyebilir.","Non-numeric user ID may not be resolvable on the host.","USER için sayısal kullanıcı ve grup kimliği belirtin.","Specify numeric user and group IDs for USER."),
"DL4006":("Pipe hattında hata durumu SHELL seçeneğiyle ele alınmamış.","Pipeline failure handling is not enabled via SHELL.","Pipe hattı kullanan RUN talimatlarından önce SHELL'i pipefail ile ayarlayın.","Set SHELL with pipefail before RUN instructions that use pipelines."),
"SC2046":("Tırnaksız komut değiştirme; kelime bölme/glob oluşabilir.","Unquoted command substitution; word splitting/globbing may occur.","Komut değiştirmeyi uygun biçimde tırnaklayın veya dizi kullanın.","Quote command substitution appropriately or use an array."),
"SC2086":("Shell değişkeni tırnaksız; kelime bölme/glob riski.","Unquoted shell variable; word splitting/globbing risk.","Bağlama uygun çift tırnak kullanın ve girdi sınırlarını doğrulayın.","Quote appropriately and validate input boundaries."),
"SC1091":("ShellCheck dahil edilen kaynak dosyayı inceleyemedi.","ShellCheck could not examine a sourced file.","İzinli yerel dosyayı ayrıca inceleyin; kapsamı varsaymayın.","Review the allowed local file separately; do not assume coverage."),
"SC2164":("Dizin değiştirme başarısızlığı ele alınmamış olabilir.","Directory change failure may not be handled.","cd başarısızlığında güvenli biçimde durun veya hatayı işleyin.","Stop safely or handle a failed cd."),
"SC2337":("Shell değişken ifadesi belirsiz veya taşınabilir değil.","Shell variable expression may be ambiguous or nonportable.","Değişken sözdizimini hedeflenen kabuğa uygun biçimde düzeltin.","Correct variable syntax for the intended shell."),
"CKV_DOCKER_2":("Container sağlık kontrolü eksik olabilir.","Container health check may be missing.","Çalışma ortamına uygun sağlık kontrolü tanımlayın.","Define a runtime-appropriate health check."),
"CKV_DOCKER_3":("Container varsayılan root kullanıcısıyla çalışabilir.","Container may run as the default root user.","Mümkünse ayrı, yetkisiz bir kullanıcı tanımlayın.","Define a dedicated unprivileged user where possible."),
"CKV_DOCKER_5":("Paket listesi güncellemesi bağımsız katmanda.","Package index update occurs in a separate layer.","Güncelleme ile kurulum işlemini uygun tek katmanda yapın.","Combine the index update and package installation in an appropriate single layer."),
"CKV_DOCKER_7":("Docker taban imajı latest etiketi kullanıyor.","Docker base image uses a mutable latest tag.","Desteklenen sabit sürüm veya digest kullanın.","Use a maintained fixed version or digest."),
"CKV_DOCKER_8":("Son USER talimatı root olmamalı.","Last USER instruction should not be root.","Konteyner için ayrıcalıksız bir kullanıcı tanımlayın.","Define an unprivileged user for the container."),
"DS-0001":("Docker imajı sabit olmayan latest etiketi kullanıyor.","Docker image uses the mutable latest tag.","Taban imaj için açık bir sürüm etiketi veya digest kullanın.","Use an explicit version tag or digest for the base image."),
"DS-0002":("Container imajı root kullanıcısıyla çalışıyor.","Image user should not be root.","Konteyner için ayrıcalıksız bir kullanıcı tanımlayın.","Define an unprivileged user for the container."),
"DS-0013":("Dizin değiştirmek için RUN cd kullanılmış.","RUN cd is used to change directory.","Dizin değiştirmek için WORKDIR talimatını kullanın.","Use the WORKDIR instruction to change directories."),
"DS-0017":("Paket yöneticisi güncellemesi tek başına RUN talimatında.","Package-manager update runs alone in a RUN instruction.","Güncelleme ve kurulumu uygun tek katmanda birleştirin; önbelleği temizleyin.","Combine update and install in an appropriate single layer and clean the cache."),
"DS-0026":("Container için HEALTHCHECK tanımlanmamış.","No HEALTHCHECK is defined for the container.","Çalışma ortamına uygun bir HEALTHCHECK talimatı ekleyin.","Add a runtime-appropriate HEALTHCHECK instruction."),
"DS-0029":("apt-get kurulumunda --no-install-recommends kullanılmamış.","apt-get install does not use --no-install-recommends.","Gerekmedikçe --no-install-recommends seçeneğini ekleyin.","Add --no-install-recommends unless recommended packages are required."),
"CKV2_GHA_1":("Workflow üst düzey izinleri write-all olabilir.","Workflow top-level permissions may be write-all.","Gerekli asgari izinleri açıkça belirleyin; gereksiz yazma yetkilerini kaldırın.","Declare the least required permissions and remove unnecessary write access."),
"CKV_GHA_2":("Workflow run komutları shell enjeksiyonuna açık olabilir.","Workflow run commands may be vulnerable to shell injection.","Güvenilmeyen bağlam ifadelerini ortam değişkeni üzerinden aktarın ve komutları tırnaklayın.","Pass untrusted context values through environment variables and quote commands."),
"AWS-0001":("S3 bucket ACL'ı tüm kullanıcılara okuma izni veriyor.","S3 bucket ACL allows public READ access.","S3 bucket ACL'ını kısıtlayın; public erişimi engelleyen blok politikasını etkinleştirin.","Restrict the S3 bucket ACL and enable public access block."),
"AWS-0002":("S3 bucket ACL'ı tüm kullanıcılara yazma izni veriyor.","S3 bucket ACL allows public WRITE access.","S3 bucket ACL'ını kısıtlayın; public yazma erişimini kaldırın.","Restrict the S3 bucket ACL and remove public write access."),
"AWS-0003":("S3 bucket sunucu tarafı şifreleme kullanmıyor.","S3 bucket does not enable server-side encryption.","S3 bucket için sunucu tarafı şifrelemeyi etkinleştirin.","Enable server-side encryption for the S3 bucket."),
"AWS-0004":("S3 bucket sürümleme etkin değil.","S3 bucket versioning is not enabled.","S3 bucket üzerinde sürümlemeyi etkinleştirin.","Enable versioning on the S3 bucket."),
"AWS-0005":("S3 bucket erişim günlüklemesi kapalı.","S3 bucket access logging is not enabled.","S3 bucket için erişim günlüklemesini etkinleştirin.","Enable access logging for the S3 bucket."),
"AWS-0006":("S3 bucket HTTPS yerine HTTP erişimine izin verebilir.","S3 bucket may allow insecure non-TLS access.","Yalnız HTTPS erişimine izin veren bucket politikası tanımlayın.","Apply a bucket policy that requires secure transport (HTTPS)."),
"AWS-0007":("S3 bucket public erişim blokları kapalı olabilir.","S3 bucket public access block may be disabled.","Hesap ve bucket düzeyinde public access block ayarlarını etkinleştirin.","Enable public access block at account and bucket level."),
"CWE-476":("Olası null işaretçi erişimi.","Potential null pointer dereference.","İşaretçinin geçerli olduğunu erişimden önce doğrulayın.","Validate pointer lifetime and non-null state before dereferencing."),
"CWE-295":("Sertifika güven doğrulaması sorunu.","Certificate trust validation issue.","Beklenen CA ve sertifika zincirini doğrulayın.","Verify the expected CA and certificate chain."),
"CWE-120":("Olası tampon taşması.","Potential buffer overflow.","Sınırları denetlenen güvenli dize/bellek işlemleri kullanın.","Use bounds-checked string and memory operations."),
"CWE-326":("Güvensiz veya eski kriptografik protokol.","Weak or obsolete cryptographic protocol.","Eski TLS seçeneklerini kapatın; TLS 1.2/1.3 kullanın.","Disable obsolete TLS options; use TLS 1.2/1.3."),
"assert_used":("Python assert ifadesi kullanılmış.","Python assert statement used.","Test dışı kodda assert yerine açık hata kontrolü kullanın; assert -O ile kaldırılır ve güvenlik kontrolü için uygun değildir.","Outside tests prefer an explicit check; assert is removed with -O and is not a security control."),
"B101":("Python kodunda assert ifadesi kullanılmış.","Python assert statement used.","Test dışı kodda assert yerine açık hata kontrolü kullanın; assert -O ile kaldırılır ve güvenlik kontrolü için uygun değildir.","Outside tests prefer an explicit check; assert is removed with -O and is not a security control."),
"B105":("Sabit kodlanmış parola benzeri dize.","Hardcoded password-like string.","Gerçek sırsa iptal edin ve güvenli sır deposu kullanın; test verisiyse bağlamı doğrulayın.","If it is a real secret, revoke it and use a secure secret store; if test data, verify context."),
"B106":("Fonksiyon argümanında sabit parola benzeri dize.","Hardcoded password-like string in function argument.","Gerçek kimlik bilgisini kaynaktan kaldırın; test verisiyse bağlamı doğrulayın.","Remove real credentials from source; if test data, verify context."),
"B107":("Varsayılan argümanda sabit parola benzeri dize.","Hardcoded password-like string in default argument.","Gerçek sırları varsayılan değer olarak kullanmayın.","Do not use real secrets as default values."),
"B311":("Kriptografik olmayan rastgele sayı üreteci.","Non-cryptographic random number generator.","Güvenlikle ilgili seçimlerde secrets modülünü kullanın; kriptografik olmayan kullanımda risk düşüktür.","Use the secrets module for security-relevant choices; risk is low for non-cryptographic use."),
"CKV_AWS_18":("S3 bucket erişim günlüklemesi etkin değil.","S3 bucket access logging is not enabled.","S3 bucket için erişim günlüklemesini etkinleştirin.","Enable access logging for the S3 bucket."),
"CKV_AWS_19":("S3 bucket sunucu tarafı şifreleme kullanmıyor.","S3 bucket server-side encryption is not enabled.","S3 bucket için sunucu tarafı şifrelemeyi etkinleştirin.","Enable server-side encryption for the S3 bucket."),
"CKV_AWS_20":("S3 bucket public okuma erişimine açık.","S3 bucket allows public read access.","Public erişimi engelleyen bucket politikası ve public access block uygulayın.","Apply a public access block and restrict public bucket access."),
"CKV_AWS_21":("S3 bucket sürümleme etkin değil.","S3 bucket versioning is not enabled.","S3 bucket üzerinde sürümlemeyi etkinleştirin.","Enable versioning on the S3 bucket."),
"CKV_AWS_23":("S3 bucket erişimi HTTPS ile sınırlandırılmamış.","S3 bucket access is not restricted to HTTPS.","Yalnız HTTPS erişimine izin veren bucket politikası tanımlayın.","Apply a bucket policy that requires HTTPS."),
"CKV_AWS_24":("S3 bucket KMS ile şifrelenmemiş.","S3 bucket is not encrypted with KMS.","S3 bucket için KMS tabanlı şifrelemeyi etkinleştirin.","Enable KMS-based encryption for the S3 bucket."),
"CKV_AWS_63":("EBS birimi şifrelenmemiş.","EBS volume is not encrypted.","EBS birimleri için varsayılan şifrelemeyi etkinleştirin.","Enable default encryption for EBS volumes."),
"CKV_AWS_79":("S3 bucket public ACL'e izin veriyor.","S3 bucket allows public ACLs.","Public ACL erişimini engelleyen bucket ayarlarını uygulayın.","Block public ACLs on the S3 bucket."),
"CKV_AWS_92":("Güvenlik grubu gelen trafiği tüm internetten kabul ediyor.","Security group allows ingress from the entire internet.","Gelen trafiği yalnız gerekli güvenilir kaynaklarla sınırlandırın.","Restrict ingress to required trusted sources only."),
"CKV_AWS_93":("IAM politikası joker izinler içeriyor.","IAM policy contains wildcard permissions.","Politikadaki joker izinleri gerekli eylem ve kaynaklarla sınırlandırın.","Replace wildcard permissions with required actions and resources."),
"actionlint-syntax-check":("GitHub Actions iş akışı sözdizimi hatası.","GitHub Actions workflow syntax error.","İş akışı YAML sözdizimini actionlint raporundaki satıra göre düzeltin.","Fix the workflow YAML syntax according to the actionlint report."),
"actionlint-expression":("GitHub Actions ifade değerlendirmesi güvenilmeyen bağlamı doğrudan kullanıyor olabilir.","GitHub Actions expression may use untrusted context directly.","Güvenilmeyen bağlam ifadelerini ortam değişkeni üzerinden aktarın ve ifadeyi doğrulayın.","Pass untrusted context expressions through environment variables and validate the expression."),
"actionlint-shellcheck":("İş akışı run komutunda kabuk uyarısı var.","Workflow run command has a shell warning.","Run komutlarını tırnaklayın veya shellcheck bulgusunu bağlama göre düzelterek kabuk güvenliğini sağlayın.","Quote run commands or address the shellcheck finding according to context."),
"actionlint-pyflakes":("İş akışındaki Python kodu statik uyarı içeriyor.","Python code in workflow has a static warning.","Python adımındaki uyarıyı düzeltin veya adımı ayrı bir betiğe taşıyın.","Fix the Python warning or move the step into a separate script."),
}
def guidance(f,lang):
    en=lang=="en"
    rule=f.get("rule_id") or ""
    if rule in _GUIDE:
        pair=_GUIDE[rule];return {"explanation":pair[1 if en else 0],"suggestion":pair[3 if en else 2]}
    cwe=next((x["id"] for x in references(f) if x["id"].startswith("CWE-")),"")
    if cwe in _GUIDE:
        pair=_GUIDE[cwe];return {"explanation":pair[1 if en else 0],"suggestion":pair[3 if en else 2]}
    if any(x["id"].startswith("CVE-") for x in references(f)):
        return {"explanation":"Known vulnerability candidate; verify package and affected version." if en else "Bilinen zafiyet adayı; paket ve etkilenen sürümü doğrulayın.","suggestion":"Check the linked advisory and upgrade to a supported fixed version after testing." if en else "Bağlantılı duyuruyu inceleyip test sonrası desteklenen düzeltilmiş sürüme geçin."}
    return {"explanation":"Scanner finding; review original evidence and rule context." if en else "Motor bulgusu; özgün kanıtı ve kural bağlamını inceleyin.","suggestion":"Review the rule, location and reachability; confirm before remediation." if en else "Kuralı, konumu ve erişilebilirliği inceleyin; düzeltmeden önce doğrulayın."}

class Reviews:
    def __init__(self,path):
        self.path=Path(path);self.lock=threading.Lock()
    def load(self):
        try:return json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:return {}
    def set(self,sid,fid,status,reason,scope=None):
        if status not in {"unreviewed","confirmed","false_positive","accepted_risk","needs_review"}:raise ValueError("Invalid review status")
        if status!="unreviewed" and not reason.strip():raise ValueError("Review reason required")
        if len(reason)>500:raise ValueError("Review reason too long")
        from datetime import datetime,timezone
        with self.lock:
            data=self.load();data[f"{sid}:{fid}"]={"status":status,"reason":redact_text(reason.strip()),"reviewed_at":datetime.now(timezone.utc).isoformat(),"scope":scope}
            self.path.parent.mkdir(parents=True,exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=self.path.parent)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(data, f, ensure_ascii=False)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp, self.path)
            finally:
                Path(tmp).unlink(missing_ok=True)
    def annotate(self,scan,lang):
        data=self.load();out=[]
        for f in scan.get("findings",[]):
            row=dict(f)
            for key in ("title","description","remediation","redacted_evidence","file_path","url"):
                if row.get(key):row[key]=redact_text(str(row[key]))
            workspace=scan.get("workspace_path","")
            row["category"]=category(f,workspace)
            row.update(classify(f,lang))
            row.update(context_assessment(f,row["category"],lang))
            row["issue_group"]=issue_group(f,workspace)
            row["engine_evidence"]=scan.get("summary",{}).get("merged_evidence",{}).get(f.get("fingerprint"),[])
            row["references"]=references(f);row.update(guidance(f,lang))
            known=f.get("rule_id") in _GUIDE or any(x["id"] in _GUIDE for x in row["references"])
            row["display_title"]=row["explanation"] if lang!="en" and known else row.get("title","")
            row["review"]=data.get(f"{scan['id']}:{f.get('id')}",{"status":"unreviewed","reason":""})
            if row["review"].get("scope") and row["review"]["scope"]!=review_scope(f,scan):
                row["review"]={"status":"needs_review","reason":""}
            out.append(row)
        return out

def review_scope(f,scan):
    import hashlib
    # Scope is bound to this exact observed item, not automatically inherited by later scans.
    keys=("id","tool","rule_id","fingerprint","severity","confidence","line","url","title","description","redacted_evidence")
    payload=[scan.get("id"),scan.get("project_source"),relative_path(f,scan.get("workspace_path","")),[f.get(k) for k in keys]]
    return hashlib.sha256(json.dumps(payload,ensure_ascii=False,separators=(",",":")).encode()).hexdigest()

def kind_label(value,lang):
    labels={"vulnerability":("Güvenlik açığı","Vulnerability"),"potential_risk":("Olası güvenlik riski","Potential security risk"),"hardening":("Sertleştirme","Hardening"),"software_bug":("Yazılım hatası","Software bug"),"information":("Bilgilendirme","Information")}
    return labels.get(value,labels["potential_risk"])[lang=="en"]

def category_label(value,lang):
    labels={"test":("Test kodu","Test code"),"example":("Örnek","Example"),"unknown":("Bilinmiyor","Unknown"),"production_candidate":("Üretim adayı","Production candidate"),"ci":("CI/CD","CI/CD"),"deployment":("Dağıtım yapılandırması","Deployment configuration"),"third_party":("Üçüncü taraf","Third-party"),"documentation":("Dokümantasyon","Documentation")}
    return labels.get(value,labels["unknown"])[lang=="en"]
def review_label(value,lang):
    labels={"unreviewed":("İncelenmedi","Unreviewed"),"confirmed":("Doğrulandı","Confirmed"),"false_positive":("Yanlış pozitif","False positive"),"accepted_risk":("Risk kabul edildi","Risk accepted"),"needs_review":("Yeniden incelenecek","Needs review")}
    return labels.get(value,labels["unreviewed"])[lang=="en"]
