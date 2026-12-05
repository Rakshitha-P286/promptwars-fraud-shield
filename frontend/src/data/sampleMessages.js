export const SAMPLE_MESSAGES = [
  {
    id: 'kyc-suspension',
    label: 'Fake Bank KYC Suspension',
    expectedKind: 'fraud',
    channel: 'sms',
    sender: 'VM-SBIKYC',
    subject: '',
    message:
      'Dear customer, your SBI bank account will be suspended today due to incomplete KYC. Update your PAN immediately at http://sbi-kyc-update.xyz/verify to avoid permanent block.',
  },
  {
    id: 'otp-scam',
    label: 'OTP-Sharing Scam',
    expectedKind: 'fraud',
    channel: 'sms',
    sender: '+91-9876501234',
    subject: '',
    message:
      'URGENT: Your HDFC debit card was charged Rs. 19,500. Our verification officer is calling to cancel this transaction. Share the 6-digit OTP and ATM PIN immediately or funds cannot be reversed.',
  },
  {
    id: 'courier-fee',
    label: 'Fake Courier Payment',
    expectedKind: 'fraud',
    channel: 'sms',
    sender: 'INDPOST-ALRT',
    subject: '',
    message:
      'India Post Alert: Your parcel IN88421 is held at customs due to incomplete address. Pay Rs. 45 redelivery fee within 12 hours via https://bit.ly/indpost-track-fee or parcel will be returned.',
  },
  {
    id: 'job-offer',
    label: 'Fraudulent Job Offer',
    expectedKind: 'fraud',
    channel: 'whatsapp',
    sender: '+91-9123456780',
    subject: '',
    message:
      'Congratulations! Part-time work from home job offer: earn Rs. 3,500 to Rs. 8,000 daily liking YouTube videos. Pay Rs. 499 refundable registration fee via UPI jobdesk@okaxis and message our HR on Telegram immediately.',
  },
  {
    id: 'digital-arrest',
    label: 'Digital Arrest Impersonation',
    expectedKind: 'fraud',
    channel: 'whatsapp',
    sender: 'CBI-Cyber-Desk',
    subject: '',
    message:
      'FINAL NOTICE from CBI Cyber Crime & Narcotics Dept: An illegal parcel with your Aadhaar was seized. You are placed under Digital Arrest via WhatsApp video call. Do not inform family and transfer Rs. 50,000 verification deposit via UPI to avoid immediate arrest warrant.',
  },
  {
    id: 'bank-legit',
    label: 'Normal Bank Transaction Alert',
    expectedKind: 'legitimate',
    channel: 'sms',
    sender: 'AD-HDFCBK',
    subject: '',
    message:
      'HDFC Bank: Rs. 640.00 debited from A/c XX4812 on 05-12-26 via UPI to Swiggy. Avl Bal: Rs. 18,240.50. If not done by you, call 18002026161 or visit official app. Never share OTP or PIN.',
  },
  {
    id: 'personal-legit',
    label: 'Ordinary Personal Message',
    expectedKind: 'legitimate',
    channel: 'whatsapp',
    sender: 'Rohan',
    subject: '',
    message:
      'Hey! Running 15 mins late because of traffic near MG Road. Can you grab two coffees? I will GPay you once I reach.',
  },
  {
    id: 'email-phish',
    label: 'Email Account Suspension Phish',
    expectedKind: 'fraud',
    channel: 'email',
    sender: 'security-alert@hdfc-kyc-desk.top',
    subject: 'Final Notice: Re-KYC Mandatory Within 24 Hours',
    message:
      'Dear Account Holder, your netbanking access will be deactivated within 24 hours due to pending e-KYC verification. Confirm your PAN and debit card details at https://hdfc-kyc-desk.top/rekyc immediately.',
  },
]
