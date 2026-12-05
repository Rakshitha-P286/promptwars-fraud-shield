export const SAMPLE_URLS = [
  {
    id: 'legit-hdfc',
    label: 'Legitimate Bank HTTPS URL',
    kind: 'legitimate',
    url: 'https://www.hdfcbank.com/personal/pay',
  },
  {
    id: 'shortener-bitly',
    label: 'Shortened URL (bit.ly)',
    kind: 'suspicious',
    url: 'https://bit.ly/indpost-track-fee',
  },
  {
    id: 'ip-url',
    label: 'IP-Address-Based URL',
    kind: 'suspicious',
    url: 'http://198.51.100.42:8080/sbi-login',
  },
  {
    id: 'lookalike-kyc',
    label: 'Lookalike Domain (.xyz + HTTP)',
    kind: 'suspicious',
    url: 'http://sbi-kyc-update.xyz/verify',
  },
  {
    id: 'deceptive-sub',
    label: 'Deceptive Subdomain',
    kind: 'suspicious',
    url: 'https://sbi.co.in.verify-account.xyz/login',
  },
  {
    id: 'encoded-redirect',
    label: 'Suspicious Encoding & Open Redirect',
    kind: 'suspicious',
    url: 'https://portal.example.com/auth?next=http%3A%2F%2Fevil-login.xyz%2Fsteal&x=%252e%252e%252f',
  },
  {
    id: 'userinfo-at',
    label: 'Misleading @ Authority Trick',
    kind: 'suspicious',
    url: 'https://hdfcbank.com@evil-portal.xyz/login',
  },
]
