package com.phishshield.config;

import com.phishshield.model.QuizChannel;
import com.phishshield.model.QuizQuestion;

import java.util.List;

/**
 * Example messages for the awareness quiz. Phone numbers are masked and all
 * suspicious domains are examples for training only.
 */
final class QuizSeedData {

    private QuizSeedData() {
    }

    static List<QuizQuestion> questions() {
        return List.of(
                new QuizQuestion(QuizChannel.EMAIL,
                        "Netflix Billing <billing@netflix-account-update.com>",
                        "Your membership is on hold",
                        "Dear Customer,\n\nWe were unable to process your last payment. Please update your billing "
                                + "information within 24 hours or your account will be suspended.\n\n"
                                + "Update now: http://netflix-account-update.com/billing\n\nThe Netflix Team",
                        true,
                        "This is phishing. Netflix only sends email from netflix.com. The sender uses a different "
                                + "domain that merely contains the word \"netflix\", and the message uses fear "
                                + "(suspension) plus a deadline to rush you into entering card details.",
                        "Sender domain is netflix-account-update.com, not netflix.com|Generic greeting \"Dear Customer\""
                                + "|24-hour deadline and suspension threat|Link uses insecure http://"),

                new QuizQuestion(QuizChannel.SMS,
                        "+91 98XXXXXX41",
                        null,
                        "SBI: Dear customer your YONO account will be BLOCKED today. Update your PAN card immediately "
                                + "to continue: http://sbi-kyc-update.in/login",
                        true,
                        "This is phishing. Banks do not send KYC or PAN update links by SMS, and official SBI sites "
                                + "are sbi.co.in and onlinesbi.sbi. The message comes from a personal mobile number "
                                + "and threatens to block your account today.",
                        "Sent from a personal mobile number|Link domain is sbi-kyc-update.in, not an SBI domain"
                                + "|Threat of blocking the account today|Asks for PAN/KYC details through a link"),

                new QuizQuestion(QuizChannel.EMAIL,
                        "Google <no-reply@accounts.google.com>",
                        "Security alert",
                        "New sign-in to your Google Account\n\nWe noticed a new sign-in to your Google Account on a "
                                + "Windows device. If this was you, you don't need to do anything. If not, we'll help "
                                + "you secure your account.\n\nYou can also see security activity at\n"
                                + "https://myaccount.google.com/notifications",
                        false,
                        "This is genuine. It comes from accounts.google.com, it does not ask for your password or "
                                + "any details, and it points you to Google's real account page that you could also "
                                + "type yourself.",
                        "Sender domain is google.com|No request for passwords or codes"
                                + "|Link goes to myaccount.google.com|Calm tone, no deadline"),

                new QuizQuestion(QuizChannel.SMS,
                        "AX-DIGILK",
                        null,
                        "482913 is your OTP to sign in to DigiLocker. It is valid for 10 minutes. Do not share this "
                                + "OTP with anyone. -DigiLocker",
                        false,
                        "This is genuine, if you just tried to sign in. It contains no link, asks you to do nothing "
                                + "and warns you not to share the code. If you did NOT request it, simply ignore it "
                                + "and never tell the code to anyone who calls you about it.",
                        "Registered sender ID instead of a phone number|No link and no request"
                                + "|Warns you not to share the OTP|Only expected right after you sign in"),

                new QuizQuestion(QuizChannel.WEBSITE,
                        "http://paypa1.com.secure-login.xyz/signin",
                        "Log in to your PayPal account",
                        "A page with the PayPal logo asks for your email, password, card number, expiry date and "
                                + "CVV \"to verify your identity\" before you can log in.",
                        true,
                        "This is phishing. The real website is secure-login.xyz: \"paypa1.com\" at the start is only "
                                + "a subdomain, and it uses the number 1 instead of the letter l. A real login page "
                                + "never asks for full card details and always uses https.",
                        "\"paypa1\" uses the digit 1 instead of l|Real domain is secure-login.xyz"
                                + "|Insecure http:// page|Asks for card number and CVV at login"),

                new QuizQuestion(QuizChannel.EMAIL,
                        "Amazon Rewards <rewards@amaz0n-gifts.top>",
                        "Congratulations! You've won a Rs. 50,000 gift card!!!",
                        "Dear valued member,\n\nYou have been selected as our lucky winner! Claim your Rs. 50,000 "
                                + "Amazon gift card within 2 hours. To release the prize, pay a small processing fee "
                                + "of Rs. 99 via UPI on the next page.\n\nClaim now: https://amaz0n-gifts.top/claim",
                        true,
                        "This is phishing. \"amaz0n\" uses a zero instead of the letter o, and the .top domain is "
                                + "not Amazon's. Real prizes never ask you to pay a fee first.",
                        "\"amaz0n\" with a zero|Unexpected prize you never entered for"
                                + "|Asks for a processing fee|2-hour deadline and many exclamation marks"),

                new QuizQuestion(QuizChannel.EMAIL,
                        "IRCTC <ticketadmin@irctc.co.in>",
                        "Booking Confirmation PNR 4521367890",
                        "Your e-ticket for train 12728 on 15-Nov-2026 has been booked. Please carry a valid photo ID "
                                + "during the journey. For booking history log in at irctc.co.in.\n\nHappy journey!",
                        false,
                        "This is genuine. It comes from irctc.co.in, matches a booking you would have made, and only "
                                + "gives information without asking for anything.",
                        "Sender domain is irctc.co.in|Specific booking details|No link to click and no request"),

                new QuizQuestion(QuizChannel.SMS,
                        "+91 70XXXXXX12",
                        null,
                        "Dear consumer, your electricity power will be disconnected tonight at 9.30 pm because your "
                                + "previous month bill was not updated. Please immediately contact our electricity "
                                + "officer 98XXXXXX55. Thank you.",
                        true,
                        "This is a well-known electricity bill scam. Power companies send official notices and bills, "
                                + "not threats from personal numbers. The \"officer\" will ask you to install a "
                                + "remote-access app or pay through a link.",
                        "Personal mobile numbers|Disconnection threat for tonight|Asks you to call an \"officer\""),

                new QuizQuestion(QuizChannel.EMAIL,
                        "Principal Office <principal.office.urgent@gmail.com>",
                        "Are you available?",
                        "Hi,\n\nI need a quick favour. Please buy 5 Google Play gift cards of Rs. 2,000 each for a "
                                + "meeting and send me the codes. I'm in a meeting and can't talk right now, so reply "
                                + "here only. I will repay you today.\n\nSent from my phone",
                        true,
                        "This is phishing (CEO fraud). An official from your college or office would use the "
                                + "institution's own email domain, not a free Gmail account. Requests for gift card "
                                + "codes are always a scam.",
                        "Free gmail.com address pretending to be an office|Gift card codes requested"
                                + "|Says they cannot talk, so you cannot verify"),

                new QuizQuestion(QuizChannel.WEBSITE,
                        "https://www.onlinesbi.sbi/",
                        "State Bank of India - Personal Banking",
                        "You typed onlinesbi.sbi into the address bar yourself. The login page asks for your "
                                + "username and password only, and shows the bank's usual security tips.",
                        false,
                        "This is genuine. onlinesbi.sbi is SBI's official internet banking domain, and you reached it "
                                + "by typing the address yourself rather than by clicking a link.",
                        "Official domain onlinesbi.sbi|Opened by typing the address, not from a link"
                                + "|Asks only for username and password"),

                new QuizQuestion(QuizChannel.EMAIL,
                        "DHL Express <delivery@dhl-parcel-notice.com>",
                        "Delivery failed - action required",
                        "Your parcel could not be delivered because of an incomplete address. Open the attached "
                                + "invoice DHL_Invoice.zip and enable editing to reschedule delivery. Unclaimed parcels "
                                + "are returned after 48 hours.",
                        true,
                        "This is phishing. The domain dhl-parcel-notice.com is not dhl.com, and a .zip attachment "
                                + "that asks you to \"enable editing\" is a classic way to install malware.",
                        "Sender domain is not dhl.com|.zip attachment|Asks you to enable editing|Deadline pressure"),

                new QuizQuestion(QuizChannel.SMS,
                        "AM-AMAZON",
                        null,
                        "Delivered: Your package with Boat Earbuds was delivered. Track or return items from Your "
                                + "Orders in the Amazon app.",
                        false,
                        "This is genuine. It comes from a registered business sender ID, contains no link and asks "
                                + "you to use the official app you already have.",
                        "Registered sender ID|No link|Points you to the official app"),

                new QuizQuestion(QuizChannel.EMAIL,
                        "Microsoft 365 <admin@micros0ft-support.com>",
                        "Mailbox storage full",
                        "Your mailbox has exceeded its storage limit. You will stop receiving emails. Verify your "
                                + "password at https://bit.ly/m365-verify to increase your storage for free.",
                        true,
                        "This is phishing. \"micros0ft\" has a zero instead of an o, the link is shortened to hide "
                                + "where it goes, and Microsoft never asks you to verify your password by email.",
                        "\"micros0ft\" with a zero|Shortened bit.ly link|Asks for your password"),

                new QuizQuestion(QuizChannel.SMS,
                        "+91 63XXXXXX08",
                        null,
                        "Part time job! Earn Rs. 5000 per day just by liking YouTube videos from home. Limited seats. "
                                + "Contact HR on WhatsApp: wa.me/9163XXXXXX08",
                        true,
                        "This is a task-based job scam. After small first payouts, victims are asked to \"invest\" "
                                + "money for bigger tasks and lose it. Real employers do not recruit through random "
                                + "SMS offering money for likes.",
                        "Unrealistic pay for simple tasks|Unknown number|Moves you to WhatsApp|\"Limited seats\" pressure"),

                new QuizQuestion(QuizChannel.EMAIL,
                        "GitHub <noreply@github.com>",
                        "[GitHub] A new SSH key was added to your account",
                        "The following SSH key was added to your account. If you believe this key was added in error, "
                                + "you can remove it at https://github.com/settings/keys",
                        false,
                        "This is genuine. It comes from github.com, the link goes to github.com, and it simply "
                                + "informs you about a change to your account.",
                        "Sender and link both on github.com|Informational, no request for details")
        );
    }
}
