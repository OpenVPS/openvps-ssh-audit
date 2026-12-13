# openvps-ssh-audit

أداة صغيرة تفحص مفاتيح SSH وإعدادات sshd وتقول لك الضعيف فيهم: مفاتيح DSA، ومفاتيح RSA صغيرة، وملفات خاصة مفتوحة الصلاحيات، ومفاتيح قديمة، وإعدادات sshd الخطرة زي PermitRootLogin وPasswordAuthentication. بايثون 3 بدون مكتبات.

Checks SSH keys and sshd settings for the usual weak spots: DSA keys, short RSA keys, private key files with loose permissions, old keys, and risky sshd settings such as PermitRootLogin and PasswordAuthentication. Pure Python 3, no dependencies.

## التثبيت / Install

```bash
git clone https://github.com/OpenVPS/openvps-ssh-audit.git
cd openvps-ssh-audit
```

## الاستخدام / Usage

```bash
# افحص ~/.ssh و/etc/ssh/sshd_config
python3 ssh_audit.py

# مجلد تاني
python3 ssh_audit.py --path /home/deploy/.ssh

# غيّر حد العمر أو اطبع JSON
python3 ssh_audit.py --max-key-age-days 365 --json
```

- `--path`: مجلد المفاتيح (الافتراضي ~/.ssh) / key directory, default ~/.ssh.
- `--sshd-config`: ملف sshd_config (الافتراضي /etc/ssh/sshd_config) / sshd config path.
- `--max-key-age-days`: أقدم عمر مقبول للمفتاح (الافتراضي 730 يوم) / oldest allowed key age.
- `--json`: مخرجات JSON / JSON output.

## بيفحص إيه / What it checks

- نوع المفتاح وحجمه، مقروء من الـ public key blob: ed25519، وRSA، وECDSA، و DSA / key type and size, read from the public blob.
- مفاتيح RSA أقل من 3072 بت / RSA below 3072 bits.
- مفاتيح DSA (مكسورة ومش المفروض تستخدم) / DSA keys.
- ملف المفتاح الخاص لو صلاحياته مفتوحة للجروب أو للكل / private key files readable by group or others.
- عمر المفتاح من تاريخ تعديل الملف / key age from the file mtime.
- سطور `authorized_keys` كل واحدة لوحدها / each authorized_keys line.
- إعدادات sshd: PermitRootLogin, PasswordAuthentication, PermitEmptyPasswords, X11Forwarding, Protocol 1, وMaxAuthTries أكبر من 6 / the risky sshd settings.

المخرجات / Output:

```
ssh-audit: /home/deploy/.ssh
  authorized_keys ssh-ed25519                  256 bits  line 1  deploy@laptop
  private        ssh-rsa                      2048 bits   id_rsa
findings
  private key  /home/deploy/.ssh/id_rsa: RSA key is 2048 bits, use 3072 or more
  private key  /home/deploy/.ssh/id_rsa: file is readable by group or others (0o644)
  line 2  /etc/ssh/sshd_config: PermitRootLogin is yes, use prohibit-password or no
RESULT  PROBLEM
```

أكواد الخروج / Exit codes:

- `0`: مفيش حاجة تستاهل التعديل / no findings.
- `1`: فيه حاجة محتاجة تتصلح / at least one finding.

## كل يوم بـ cron / Daily cron

```bash
0 8 * * * python3 /opt/openvps-ssh-audit/ssh_audit.py --sshd-config /etc/ssh/sshd_config || echo "ssh audit findings" | mail -s "ssh audit" you@example.com
```

## ملحوظة / Note

الأداة مش بتقرا محتوى المفاتيح الخاصة ولا بتبعت أي حاجة لأي مكان، كل الفحص محلي. ولو مفيش sshd_config على الجهاز (زي لابتوب عميل) بتتخطاه من غير ما تعتبره مشكلة.

The tool never reads private key material and sends nothing anywhere: everything is local. If there is no sshd_config on the machine (a client laptop, for example) it skips that check instead of reporting it.

## الترخيص / License

MIT
