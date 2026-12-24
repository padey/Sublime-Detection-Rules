# Sublime Detection Rules

```none
   _____       __    ___                   _____                      _ __         
  / ___/__  __/ /_  / (_)___ ___  ___     / ___/___  _______  _______(_) /___  __  
  \__ \/ / / / __ \/ / / __ `__ \/ _ \    \__ \/ _ \/ ___/ / / / ___/ / __/ / / /  
 ___/ / /_/ / /_/ / / / / / / / /  __/   ___/ /  __/ /__/ /_/ / /  / / /_/ /_/ /   
/____/\__,_/_.___/_/_/_/ /_/ /_/\___/   /____/\___/\___/\__,_/_/  /_/\__/\__, /    
                  _________         ____       __            __  _      /____/     
   _  __   ____ _/ __/ __(_)__     / __ \___  / /____  _____/ /_(_)___  ____  _____
  | |/_/  / __ `/ /_/ /_/ / _ \   / / / / _ \/ __/ _ \/ ___/ __/ / __ \/ __ \/ ___/
 _>  <   / /_/ / __/ __/ /  __/  / /_/ /  __/ /_/  __/ /__/ /_/ / /_/ / / / (__  ) 
/_/|_|   \__,_/_/ /_/_/ /\___/  /_____/\___/\__/\___/\___/\__/_/\____/_/ /_/____/  
                   /___/                                                         
```

Hi.

My detection rules concentrate on recognising very recent attacks such as those we are currently observing… for example: PikaBot. Since they change their attack patterns quite often lately, I have different detection rules here, which of course sometimes generate false positives. My motto here is "better safe than sorry".
Some of the rules refer to the German/European area, which may lead to false positives in other countries. For this reason, please always check the rules beforehand or observe whether there are any false positives.


| Everything is a work in progress and should be reviewed before use in production. All these rules are in production use on our Sublime. |
|----|


## Detection Feeds
There are three rule folders in this repo:
1. **`detection-rules`** = These rules focus mostly on generic phishing/spam and CVEs. Very **low false positive rate**!
2. **`emerging-threats-rules`** = These rules focus on emerging threats. Rules are aggressive, so they **may produce more false positives**.
3. **`experimental-rules`** = Tests based on the Attack Score. Not meant for automatic remediation.

`archive` contains outdated rules that are no longer maintained. Please exclude this folder from your feed.

## Detection Rule Overview

### detection-rules

| Rule | File | Description | Classification | Severity |
|----|----|----|----|----|
| Abuse: Sending from onmicrosoft.com domain | [abuse_onmicrosoft_domain.yml](detection-rules/abuse_onmicrosoft_domain.yml) | WORK IN PROGRESS, False-Positive possible! | Spam / Phishing | Low |
| Phishing: Imitates Microsoft/Google uses Wikimedia logos | [abuse_wikimedia.yml](detection-rules/abuse_wikimedia.yml) | Imitates Microsoft/Google and inserts logos from Wikimedia into the body. | Phishing | Medium |
| Attachment: Pika Pika - PikaBot PDF with embedded links | [attachment_pdf_pikabot.yml](detection-rules/attachment_pdf_pikabot.yml) | The PDF attachment contains malicious samples that point to PikaBot. | Malware | High |
| Brand Impersonation: Noerr Law Firm (Lookalike Domain with File Share) | [Brand Impersonation_ Noerr Law Firm (Lookalike Domain with File Share).yml](detection-rules/Brand%20Impersonation_%20Noerr%20Law%20Firm%20%28Lookalike%20Domain%20with%20File%20Share%29.yml) | Detects lookalike domain impersonation of German law firm Noerr, specifically targeting attacks using "noerrr.de" (3 r's) or similar typosquatted domains. | Phishing | Medium |
| Brand Impersonation: Volksbank/Raiffeisenbank German Banking Phishing | [Brand Impersonation_ VolksbankRaiffeisenbank German Banking Phishing.yml](detection-rules/Brand%20Impersonation_%20VolksbankRaiffeisenbank%20German%20Banking%20Phishing.yml) | Detects credential phishing attacks impersonating German Volksbank/Raiffeisenbank banks. | Phishing | High |
| Spam: Financial Callback phishing with strange words / expressions | [callback_scam_financial.yml](detection-rules/callback_scam_financial.yml) | An email with strange words that are often used in financial fraud. | Spam | Low |
| Phishing: Canva.com link with suspicious words in body | [canva_link.yml](detection-rules/canva_link.yml) | Message contains use of an attachment on canva.com. | Phishing | Medium |
| Credential Phishing: Short body text with embedded image and undisclosed recipients | [credential_phishing_short_body_image_download.yml](detection-rules/credential_phishing_short_body_image_download.yml) | Detects emails that have a very short body text (usually signature) and where only an image is embedded where an action is requested (download, view, document) - currently used a lot by attackers with Evilproxy. | Phishing | High |
| Outlook Vulnerability Leak NTLM Hashes / CVE-2023-35636 | [cve_outlook_ntlm_hash_CVE-2023-35636.yml](detection-rules/cve_outlook_ntlm_hash_CVE-2023-35636.yml) | Varonis Threat Labs discovered a new Outlook vulnerability and three new ways to access NTLM v2 hashed passwords by exploiting Outlook, Windows Performance Analyzer (WPA), and Windows File Explorer. | Vulnerability | High |
| Callback Phishing: Fake Invoice | [fake_invoice.yml](detection-rules/fake_invoice.yml) | This rule scans for a QR code in the pdf attachment for a bank:// link to create a SEPA payment. | Callback Phishing | High |
| SendinBlue SMTP Relay | [headers_sendinblue.yml](detection-rules/headers_sendinblue.yml) | Detects emails sent by SendinBlue SMTP relay. | Spam / Phishing | High |
| Brand impersonation: Telekom | [impersonation_telekom.yml](detection-rules/impersonation_telekom.yml) | Impersonation of the Deutsche Telekom. | Phishing | Medium |
| Suspicious German Job Application (Fake Mailer & Free Mailer) | [Inbound_ Suspicious German Job Application (Fake Mailer and Free Mailer).yml](detection-rules/Inbound_%20Suspicious%20German%20Job%20Application%20%28Fake%20Mailer%20and%20Free%20Mailer%29.yml) | This rule detects automated malicious email campaigns disguised as German job applications ("Bewerbungen"). | Malware | High |
| Info: BULK Mail | [info_cisco_esa_bulk_mail.yml](detection-rules/info_cisco_esa_bulk_mail.yml) | Cisco classifies these messages as advertising messages sent by unrecognized marketing groups. | Info | Informational |
| Info: SPAM Mail | [info_cisco_esa_bulk_spam.yml](detection-rules/info_cisco_esa_bulk_spam.yml) | Cisco classifies these messages as advertising messages sent by unrecognized marketing groups. | Info | Informational |
| Info: Marketing Mail | [info_cisco_esa_marketing_mail.yml](detection-rules/info_cisco_esa_marketing_mail.yml) | Cisco classifies these messages as advertising messages sent by unrecognized marketing groups, for example, newsletters from TechTarget, a technology media company. | Info | Informational |
| Link: Adclick Doubleclick Redirect Abuse | [link_adclick_doubleclick_abuse.yml](detection-rules/link_adclick_doubleclick_abuse.yml) | Threat actors sending out a malspam campaign that abuses Google DoubleClick Ad network as an open redirect to lure people into downloading a malicious .url file that leads to DarkGate. | Spam / Phishing | High |
| Link: Redirect to other URLs in Body Links | [link_body_link_redirect.yml](detection-rules/link_body_link_redirect.yml) | The URL(s) in the body have indicators for redirection to another URL. | Spam / Phishing | Low |
| Credential phishing: with no recipients or recipients to eq sender | [link_credential_phishing_none_reply.yml](detection-rules/link_credential_phishing_none_reply.yml) | Body contains language resembling credential theft, from a unknown sender. | Phishing | High |
| Link: PikaBot link in message body (Dec23) | [link_pikabot_dec23.yml](detection-rules/link_pikabot_dec23.yml) | A malicious link in the message body that matches the pattern of the current PikaBot attack wave. | Malware | High |
| Link: SMB link in message body | [link_smb_zip.yml](detection-rules/link_smb_zip.yml) | Attackers are using a link to SMB share in emails to bypass the warning message about running a potentially malicious file. | Malware | High |
| LLM / Clanker HTML Artifacts (Broad + Thread Aware) | [llm_clanker_artifacts.yml](detection-rules/llm_clanker_artifacts.yml) | Detects AI/LLM-generated HTML artifacts commonly observed in phishing campaigns, including prompt-leak HTML comments, template placeholders, sloppy development artifacts, and related indicators. | Spam / Phishing | Medium |
| Callback Phishing: Fake Insolvency Proceedings Asset Catalog | [Noerr_Impersonation.yml](detection-rules/Noerr_Impersonation.yml) | This rule scans for a QR code or specific asset keywords in PDF attachments (e.g., Porsche, Gold bars) used in fraudulent insolvency proceedings. | Callback Phishing | Medium |
| Open Redirect: calendly | [open_redirect_calendly.yml](detection-rules/open_redirect_calendly.yml) | Message contains use of an open redirect on calendly.com. | Phishing | Medium |
| Open Redirect: streetmap.co.uk | [open_redirect_streetmap.yml](detection-rules/open_redirect_streetmap.yml) | Message contains use of an open redirect on streetmap.co.uk. | Phishing | Medium |
| Phishing: PayPal Feature Abused | [paypal_abused.yml](detection-rules/paypal_abused.yml) | An ongoing PayPal email scam is exploiting the platform's address settings to send fake purchase notifications that trick users into granting remote access to scammers. | Phishing | High |
| Phishing: Abuse of Azure Communication Services | [phishing_abuse_azure_communication_service.yml](detection-rules/phishing_abuse_azure_communication_service.yml) | We have observed a recent phishing campaign that abuses Azure Communication Services to redirect to phishing URLs. | Spam / Phishing | Medium |
| Suspicious subject in capital letters only | [phishing_capital_letters.yml](detection-rules/phishing_capital_letters.yml) | Mails with only capital letters in the subject line are often used by attackers for phishing in order to put pressure on the recipient.. | Spam / Phishing | Low |
| Phishing: Fake message that the recipients domain has expired | [Phishing_Fake message that the recipients domain has expired.yml](detection-rules/Phishing_Fake%20message%20that%20the%20recipients%20domain%20has%20expired.yml) | Recognises messages that pretend your domain has expired. | Phishing | Medium |
| Phishing: Hidden characters in subject with links containing base64 | [phishing_hidden_chars.yml](detection-rules/phishing_hidden_chars.yml) | Phishing e-mail that uses hidden characters in the subject line to bypass spam filters. | Phishing | High |
| Attachment: Password protected PDF from a new sender | [phishing_new_sender_pdf_password_protected.yml](detection-rules/phishing_new_sender_pdf_password_protected.yml) | A current method of phishing attack is to send password-protected PDF files as attachments. | Phishing | Medium |
| Link: QR Code from not high trusted sender domain (first-time sender) | [phishing_qr_not_trusted.yml](detection-rules/phishing_qr_not_trusted.yml) | This rule scans attachments and the body of the email for QR codes that contain URLs that are not highly trusted and that are from first-time senders. | Spam / Phishing | Medium |
| Phishing: Storm 0539 Holiday Season | [phishing_Storm_0539.yml](detection-rules/phishing_Storm_0539.yml) | Microsoft has observed a significant surge in activity associated with the threat actor Storm-0539, known to target retail organizations for gift card fraud and theft using highly sophisticated email and SMS … | ATP / Phishing | High |
| Salesforce Infrastructure Abuse 2.0 | [salesforces_abuse.yml](detection-rules/salesforces_abuse.yml) | Identifies messages that resemble credential theft, originating from Salesforce. | Phishing | Medium |
| Scam: Phishing from booking.com domain | [scam_booking-com.yml](detection-rules/scam_booking-com.yml) | WORK IN PROGRESS, False-Positive possible! | Scam / Phishing | Low |
| Phishing: Scattered Spider Approaching | [scattered_spider.yml](detection-rules/scattered_spider.yml) | Brace yourself Scattered Spider is coming for you, maybe. | ATP / Phishing | High |
| Spam: German legal/business entity impersonation from non-German domain | [Spam_ German legalbusiness entity impersonation from non-German domain.yml](detection-rules/Spam_%20German%20legalbusiness%20entity%20impersonation%20from%20non-German%20domain.yml) | Detects spam campaigns impersonating German legal or business entities (GmbH, AG) from non-German domains targeting German recipients. | Spam | Medium |
| Spam: Europol Fake Mails | [spam_europol_fake.yml](detection-rules/spam_europol_fake.yml) | The attackers pretend to be authorities. | Spam | Low |
| Spam: Suspicious Short Email from Free-mail Domain with PDF Attachment | [spam_freemail_pdf.yml](detection-rules/spam_freemail_pdf.yml) | Detects inbound emails from either free-mail domains or non-whitelisted corporate domains that include only a PDF attachment (single or any PDF) and have fewer than 100 characters in the plain-text body. | Spam | Low |
| Spam: Payroll Fraud | [spam_payroll_fraud.yml](detection-rules/spam_payroll_fraud.yml) | The fraudster tries to change the bank account for the salary payments. | Spam | Low |
| Spam: Festive Polish Spam | [spam_polish.yml](detection-rules/spam_polish.yml) | Spam emails that are currently circulating a lot. | Spam | Low |
| Spam: Callback phishing with strange words / expressions | [spam_suspicious_callback.yml](detection-rules/spam_suspicious_callback.yml) | A very short email text with strange words in it, such as WhatsApp, from an unknown sender with a freemail account. | Spam | Low |
| Spam: UTF-8 string in sender/subject | [spam_utft8.yml](detection-rules/spam_utft8.yml) | The sender or subject contains a suspicious UTF-8 string that also could be a encoded base64 string to bypass mail filters. | Spam | Low |
| Brand impersonation: DocuSign | [sublime_edited_docusign_impersonation.yml](detection-rules/sublime_edited_docusign_impersonation.yml) | Attack impersonating a DocuSign request for signature. | Phishing | High |
| Fake parcel pick-up with suspicious language | [suspicious_parcel_pickup_notification.yml](detection-rules/suspicious_parcel_pickup_notification.yml) | The text contains keywords for picking up a parcel, contains suspicious formulations. | Phishing | Medium |
| Suspicious German values in subject | [suspicious_values_in_subject.yml](detection-rules/suspicious_values_in_subject.yml) | Detects messages with suspicious / pressurising German values in the subject. | Spam / Phishing | Low |
| Suspicious Words - Possible Callback Phishing Mail | [suspicious_words_callback_phishing.yml](detection-rules/suspicious_words_callback_phishing.yml) | This rule detects emails containing suspicious words and phrases commonly used in callback phishing attempts | Callback Phishing | Low |
| Phishing: ASCII QR Code Phishing | [tycoon2fa_qr_ascii.yml](detection-rules/tycoon2fa_qr_ascii.yml) | ASCII Chars used for QR Code Phishing, used by Tycoon2FA PaaS. | Phishing | High |
| Phishing: All recipients undisclosed with short body and link | [undisclosed_with_links.yml](detection-rules/undisclosed_with_links.yml) | All recipients are undisclosed, with links and a short body and subject from an unknown sender. | Phishing | High |
| Link: WeTransfer link from freemail | [wetransfer_freemail.yml](detection-rules/wetransfer_freemail.yml) | WeTransfer can be misused to send phishing PDFs. | Phishing | Low |

### emerging-threats-rules

| Rule | File | Description | Classification | Severity |
|----|----|----|----|----|
| Attachment: SMB Link with executable in Office Document | [attachment_pikabot_malicious_office_doc.yml](emerging-threats-rules/attachment_pikabot_malicious_office_doc.yml) | Malicious Office docs with embedded SMB/file link to trick the user into downloading a JS file. | Malware | Critical |
| Attachment: Abused UDL file potentially used for phishing | [attachment_udl.yml](emerging-threats-rules/attachment_udl.yml) | This rule finds emails with .UDL files attached. | Phishing | High |
| Emerging Threat - Attachment: SVG attachment with obfuscated code | [base64_svg.yml](emerging-threats-rules/base64_svg.yml) | Obfuscated / base64 encoded code hidden in SVG file. | Malware | Critical |
| OAuth Phishing Microsoft Online | [oauth_microsoft.yml](emerging-threats-rules/oauth_microsoft.yml) | I am currently observing a phishing campaign that abuses the official login.microsoftonline.com URL with a redirect to a malicious website after login. | Phishing | High |
| Phishing: Impersonates Microsoft / Office 365 and uses non trusted Links | [office_365.yml](emerging-threats-rules/office_365.yml) | Impersonates Microsoft / Office 365 and uses non trusted Links, mostly a phishing framework is used for this mails. | Phishing | High |
| Phishing: Acrobat Open Redirect Misused | [phishing_acrobat_misused.yml](emerging-threats-rules/phishing_acrobat_misused.yml) | Attackers are currently using hacked business mailboxes to send an image with an alleged OneDrive notification. | Phishing | Critical |
| Phishing: Dropbox abuse with phishing PDF files | [phishing_dropbox_abuse.yml](emerging-threats-rules/phishing_dropbox_abuse.yml) | Hacked Dropbox accounts are currently being used to send PDF files containing a phishing link. | Phishing | Critical |
| Phishing: Mail.com Redirect Misused With SharePoint Storage Impersonation | [phishing_mail_com_redirect.yml](emerging-threats-rules/phishing_mail_com_redirect.yml) | Attackers are currently using hacked business mailboxes to send an image with an alleged SharePoint Storage notification. | Phishing | Critical |
| Phishing: Narwhal Spider Legal Service | [phishing_narwhal_spider_lawyer.yml](emerging-threats-rules/phishing_narwhal_spider_lawyer.yml) | Narwhal Spider's emails began with a malicious PDF designed to look like an authentic invoice for legal services. | Phishing | High |

### experimental-rules

| Rule | File | Description | Classification | Severity |
|----|----|----|----|----|
| Experimental: First time sender with malicious attack score | [firsttime_malicious.yml](experimental-rules/firsttime_malicious.yml) | Detects only first-time senders where the email is rated as malicious, which is a good indicator of unwanted or malicious email. | Spam / Phishing | High |
| Experimental: First time sender with unknown/suspicious attack score | [firsttime_unknown.yml](experimental-rules/firsttime_unknown.yml) | Detects only first-time senders with a 'suspicious' or 'unknown' attack score verdict with a high attack score, this might be a good mail to check in a malware sandbox. | Spam / Phishing | Low |

### Contribution

If you have a suggestion for improving a detection or have found a bug, simply open a PR with your change or create an issue. Thank you very much! :)
