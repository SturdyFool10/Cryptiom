# Cryptiom End User License Agreement

Version 1. Cryptiom is owned by SturdyFool10 ("the Owner"). "Cryptiom" means the Cryptiom client, the Cryptiom server software (identity servers, guild servers and voice relays), the Cryptiom name and branding, and, if one exists, the central Cryptiom service ("the Central Service"). A server run by someone else is run by that person, not by the Owner, and that person's own rules apply on top of these.

**By using Cryptiom, as anyone other than the Owner, you agree to this agreement and to the GNU General Public License version 3 (GPL-3.0) that the software is licensed under.** If you do not agree, do not use it.

## 1. Speech

1. Cryptiom does not manage, filter or police speech that is lawful in the United States. It is built so that the people who run it cannot read your encrypted messages in the first place.
2. You agree not to use Cryptiom for speech or conduct that is unlawful under United States law, that is, speech the First Amendment to the United States Constitution does not protect and that a United States court could find criminal or actionable, for example true threats, incitement to imminent lawless action, fraud, and the content in section 3.
3. Nothing here asks a server operator or the Owner to remove lawful speech. An operator may still decide what is allowed on a server they run.

## 2. No discrimination

You agree not to discriminate against, harass, or target a person for their skin color, their political beliefs, their religion, or any other intrinsic characteristic of the person, meaning something they cannot change about themselves.

## 3. Content involving minors

Cryptiom does not endorse, and you agree not to create, share, request or distribute, child sexual abuse material (CSAM) or any other sexual content that depicts or involves people who are under the age of 18. Accounts and servers that do will be blacklisted from the Central Service, and the Owner and operators may report what they are able to report to the authorities of the United States.

## 4. No attacks on the Central Service

You agree not to intentionally attack the Central Service (if it exists), or to make its administration harder: no attempts to disrupt, overload, break into, or evade the limits, bans or blacklists of it, and no abuse of its reporting, payment or support systems.

## 5. Law, privacy, and what could be handed over

1. Cryptiom is run under the laws of the United States of America.
2. Cryptiom will not implement ID verification, or any other kind of identity verification (no government ID checks, no age verification by ID, no face or document scans) and will not weaken or compromise the security of its users for any purpose, except to answer a United States Federal warrant or another compelling legal document that originates from the United States Government.
3. A country or government that tries to force Cryptiom to comply with its own demands will be blacklisted from the Central Service instead. Cryptiom will not compromise users' security to avoid that.
4. Cryptiom is heavily encrypted, so little exists to hand over. If the Central Service exists and takes payments for premium features, what it could hold, and so what a valid United States warrant could reach, is limited to the following:
   - **Payment information** held by the Central Service and its payment processor: that a payment was made, its amount and date, the plan, the processor's customer and transaction identifiers, and what the processor itself collects (for example the card brand, the last four digits, the billing name and postal code or country). The Central Service does not keep full card numbers; the payment processor does.
   - **Identity information**: the account's username, its account number and which identity server it is on, when it registered, its status (active, suspended or deleted), the public parts of its account key log (device public keys and certificates), its public profile card and picture if you published them, and the registration code or approval record used to create it. It does **not** include your Account Root Key, your device keys, your password (only a salted hash of a value derived from it is stored), your recovery codes in a usable form, or the keys of your encrypted vault.
   - **Ciphertext**: the encrypted text of chat messages, direct messages, attachments and the encrypted account vault, which the servers cannot read, and encrypted voice packets, which a relay forwards but does not keep. Alongside it, the delivery details a server needs to route it: which account sent it, to which channel or account, when, how large it was, and the server's receipts.
   - **Community records**: a guild's signed event log (who joined, left or was banned, roles, channel structure, settings and the other things that log records in the clear), reports a member chose to send, and messages that were sent explicitly unencrypted or sign-only, which the guild server can read.
   - **Connection information** such as network addresses and timestamps, to the extent a server keeps them.
   - It would **not** include the plaintext of your encrypted messages or voice, or any key that could decrypt them, because the servers do not have them.
5. **Cryptiom Self-Host** is available worldwide, as open-source software, with every premium feature unlocked for free. People in blacklisted countries can still use Cryptiom: they only have to host it themselves.

## 6. License, ownership and the consequences of breaking it

1. Cryptiom and its backends are licensed under the GNU General Public License version 3 (GPL-3.0). They are owned by SturdyFool10 and are copyleft: if you distribute them, or a work based on them, you must do so under the same license and give the source to those who receive it.
2. Breaking the copyleft license, or using the Cryptiom name and branding wrongfully, may entitle SturdyFool10, and the real person behind an affected account on proving their identity, to take action. That includes: blacklisting identity servers and guild hosts; blacklisting user accounts; and suing the user of the application or backends, in United States courts and under United States law, for any relevant claim, including defamation, wrongful use of Cryptiom or of any branding surrounding it, and wrongful use of Cryptiom in a commercial context for profit.
3. Nothing in this agreement takes away a right the GPL-3.0 gives you in the source code. This agreement covers your use of Cryptiom's services, accounts and name, and the consequences of breaking the license; where the two ever conflict about the code itself, the GPL-3.0 wins.

## 7. Acceptance and changes

1. You accept this agreement by using Cryptiom. The client also asks you to accept it before it creates an account, and an identity server will not create an account unless the registration says which version of this agreement it accepts.
2. When this text changes, its version number changes. A new version applies to your continued use once it is shown to you.
3. This agreement is governed by the laws of the United States of America.
