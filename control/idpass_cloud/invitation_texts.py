"""The texts of the page /invitations in Turkish and English.

The page puts these texts in without escaping, so they hold no HTML.
"""

from __future__ import annotations

import json

TEXTS = {
    "tr": {
        "title": "Davetlerim",
        "account": "Giriş yaptığınız hesap",
        "no_script": "Tarayıcınızda JavaScript kapalı. Bu yüzden bu sayfadaki düğmeler çalışmaz. JavaScript ayarını açın. Sonra sayfayı yenileyin.",
        "bad_request": "İstek geçersiz",
        "no_session": "Oturum doğrulanamadı",
        "read_error": "Davetler okunamadı",
        "read_error_help": "Davetinizin olup olmadığını şu an bilmiyoruz. Biraz bekleyin ve yeniden deneyin.",
        "retry": "Yeniden dene",
        "none_title": "Bu hesap için davet yok",
        "none_other_address": "Kurum sahibi sizi başka bir e-posta adresiyle davet etmiş olabilir. Hangi adresi yazdığını kurum sahibine sorun.",
        "switch_account": "Adres farklıysa bu hesaptan çıkın. Sonra davet edilen adresle giriş yapın. Bu sayfayı yeniden açın.",
        "waiting_title": "Bekleyen davetler",
        "rights_intro": "Daveti kabul ederseniz şunlar geçerli olur:",
        "right_add": "Uygulamaya dönüş adresi ekleyebilirsiniz. Dönüş adresi, kişinin giriş yapınca döndüğü adrestir.",
        "right_see": "Uygulamanın bağlantı ayarlarını görebilirsiniz.",
        "right_scope": "Bu yetki yalnız davet edildiğiniz uygulamada geçerlidir.",
        "right_billing": "Aboneliğe ve ödemelere dokunamazsınız.",
        "no_duty": "Daveti istemiyorsanız hiçbir şey yapmanız gerekmez. Kabul ettiğiniz daveti bu sayfadan geri alamazsınız.",
        "invited_you": "sizi bu uygulama için davet etti.",
        "live_about": "Uygulama canlı ortamda. Bu ortamı gerçek kullanıcılar kullanır.",
        "test_about": "Uygulama deneme ortamında. Bu ortam yalnız deneme içindir.",
        "closed_accept": "Bu uygulama kapalı. Daveti şu an kabul edemezsiniz.",
        "accept_button": "Daveti kabul et",
        "no_waiting_title": "Bekleyen davetiniz yok",
        "no_waiting_help": "Yeni bir davet bekliyorsanız kurum sahibi başka bir e-posta adresi yazmış olabilir. Hangi adresi yazdığını kurum sahibine sorun.",
        "accepted_title": "Kabul ettiğiniz davetler",
        "accepted_help": "Bu uygulamalara dönüş adresi ekleyebilirsiniz. Dönüş adresi, kişinin giriş yapınca döndüğü adrestir.",
        "closed_address": "Bu uygulama kapalı. Uygulama kapalıyken dönüş adresi ekleyemezsiniz.",
        "organization": "Kurum",
        "environment": "Ortam",
        "live": "Canlı",
        "test": "Deneme",
        "app_number": "Uygulama numarası",
        "saved_addresses": "Kayıtlı dönüş adresleri",
        "no_addresses": "Bu uygulamada henüz dönüş adresi yok.",
        "new_address": "Yeni dönüş adresi",
        "address_hint": "Adresin tamamını yazın. Adres şuna benzer: https://site.example/giris",
        "address_warning": "Eklediğiniz adresi bu sayfadan silemezsiniz. Göndermeden önce adresi denetleyin.",
        "address_button": "Adresi ekle",
        "script": {
            "retry": "Biraz bekleyin ve yeniden deneyin. Sorun sürerse kurum sahibine haber verin.",
            "refused": "İşlem yapılamadı. Oturumunuz kapanmış ya da yetkiniz değişmiş olabilir. Sayfayı yenileyin.",
            "empty": "Dönüş adresini yazın.",
            "too_long": "Adres çok uzun. Adres en çok 2048 karakter olabilir.",
            "accept": {
                "sending": "Davet kabul ediliyor.",
                "failed": "Davet kabul edilemedi. Sayfayı yenileyin ve yeniden deneyin.",
                "unknown": "Sunucudan yanıt alamadık. Davetin kabul edilip edilmediğini bilmiyoruz. Sayfayı yenileyin. Davet hâlâ bekliyorsa yeniden kabul edin.",
            },
            "address": {
                "sending": "Adres ekleniyor.",
                "failed": "Dönüş adresi eklenemedi. Sayfayı yenileyin ve yeniden deneyin.",
                "unknown": "Sunucudan yanıt alamadık. Adresin eklenip eklenmediğini bilmiyoruz. Sayfayı yenileyin. Adres listede yoksa “Adresi ekle” düğmesine yeniden basın.",
            },
            "done": {
                "accepted": "Daveti kabul ettiniz.",
                "added": "Yeni dönüş adresi eklendi. Bu adres artık girişte çalışır.",
                "exists": "Bu adres zaten kayıtlı. Bu adres girişte çalışır.",
            },
        },
    },
    "en": {
        "title": "My invitations",
        "account": "You are signed in as",
        "no_script": "JavaScript is off in your browser. That is why the buttons on this page do not work. Turn JavaScript on. Then refresh the page.",
        "bad_request": "The request is not valid",
        "no_session": "We could not confirm that you are signed in",
        "read_error": "We could not read your invitations",
        "read_error_help": "We do not know right now if you have an invitation. Wait a moment and try again.",
        "retry": "Try again",
        "none_title": "There is no invitation for this account",
        "none_other_address": "The organization owner may have invited you with a different email address. Ask the owner which address they used.",
        "switch_account": "If it is a different address, sign out of this account. Then sign in with the invited address. Open this page again.",
        "waiting_title": "Waiting invitations",
        "rights_intro": "If you accept the invitation:",
        "right_add": "You can add a return address to the app. A return address is the address where a person lands after signing in.",
        "right_see": "You can see the connection settings of the app.",
        "right_scope": "You have these rights only in the app you are invited to.",
        "right_billing": "You cannot change the subscription or the payments.",
        "no_duty": "If you do not want the invitation, you do not need to do anything. You cannot undo an accepted invitation on this page.",
        "invited_you": "invited you to this app.",
        "live_about": "The app is in the live environment. Real users use this environment.",
        "test_about": "The app is in the test environment. This environment is only for testing.",
        "closed_accept": "This app is closed. You cannot accept the invitation right now.",
        "accept_button": "Accept the invitation",
        "no_waiting_title": "You have no waiting invitations",
        "no_waiting_help": "If you expect a new invitation, the organization owner may have used a different email address. Ask the owner which address they used.",
        "accepted_title": "Accepted invitations",
        "accepted_help": "You can add a return address to these apps. A return address is the address where a person lands after signing in.",
        "closed_address": "This app is closed. You cannot add a return address while the app is closed.",
        "organization": "Organization",
        "environment": "Environment",
        "live": "Live",
        "test": "Test",
        "app_number": "App number",
        "saved_addresses": "Saved return addresses",
        "no_addresses": "This app has no return address yet.",
        "new_address": "New return address",
        "address_hint": "Enter the full address. It looks like this: https://site.example/login",
        "address_warning": "You cannot delete an added address on this page. Check the address before you send it.",
        "address_button": "Add the address",
        "script": {
            "retry": "Wait a moment and try again. If the problem continues, tell the organization owner.",
            "refused": "This did not work. You may be signed out, or your rights may have changed. Refresh the page.",
            "empty": "Enter the return address.",
            "too_long": "The address is too long. It can have at most 2048 characters.",
            "accept": {
                "sending": "Accepting the invitation.",
                "failed": "The invitation could not be accepted. Refresh the page and try again.",
                "unknown": "We got no answer from the server. We do not know if the invitation was accepted. Refresh the page. If the invitation is still waiting, accept it again.",
            },
            "address": {
                "sending": "Adding the address.",
                "failed": "The return address could not be added. Refresh the page and try again.",
                "unknown": "We got no answer from the server. We do not know if the address was added. Refresh the page. If the address is not in the list, press “Add the address” again.",
            },
            "done": {
                "accepted": "You accepted the invitation.",
                "added": "The new return address was added. It now works for signing in.",
                "exists": "This address is already saved. It works for signing in.",
            },
        },
    },
}

# team.accept and callbacks.add answer in Turkish. A test compares this list with their source.
SERVER_MESSAGES = {
    "İstek geçersiz": "The request is not valid.",
    "İstekte izin verilmeyen alan var": "The request has a field that is not allowed.",
    "İstekte izin verilmeyen ya da eksik alan var": "The request has a field that is not allowed, or a field is missing.",
    "Uygulama numarası geçersiz": "The app number is not valid.",
    "E-posta adresi geçersiz": "The email address is not valid.",
    "Davet kabul edilemedi": "The invitation could not be accepted.",
    "Bu uygulama kapalı. Daveti kabul edemezsiniz.": "This app is closed. You cannot accept the invitation.",
    "Dönüş adresi kaydedilemedi": "The return address could not be saved.",
    "Dönüş adresi eklenemedi": "The return address could not be added.",
    "Bu uygulama kapalı. Dönüş adresi ekleyemezsiniz.": "This app is closed. You cannot add a return address.",
    "Adres eklenmedi. Bu uygulamada zaten 50 dönüş adresi var ve yenisi eklenemez. Kayıtlı adreslerden birini kullanın.": "The address was not added. This app already has 50 return addresses, and no more can be added. Use one of the saved addresses.",
    "Dönüş adresini yazın.": "Enter the return address.",
    "Adres çok uzun. Adres en çok 2048 karakter olabilir.": "The address is too long. It can have at most 2048 characters.",
    "Dönüş adresi tam bir HTTPS adresi olmalı.": "The return address must be a full HTTPS address.",
    "Adreste boşluk, Türkçe harf ya da ters eğik çizgi olamaz.": "The address cannot have a space, an accented letter such as é, or a backslash.",
    "Adreste * işareti olamaz. Adresin tamamını yazın.": "The address cannot have a * sign. Enter the full address.",
    "Adres https:// ile başlamalı.": "The address must start with https://.",
    "Adreste # işareti olamaz.": "The address cannot have a # sign.",
    "Site adında @ işareti olamaz.": "The site name cannot have an @ sign.",
    "Site adını küçük harfle yazın.": "Write the site name in lower case.",
    "Site adından sonra :443 yazmayın.": "Do not write :443 after the site name.",
    "Site adından sonra / yazın.": "Write a / after the site name.",
}


def script_json(lang: str) -> str:
    """The texts of the page script. Without <, > and & the value cannot end the script element."""
    texts = {**TEXTS[lang]["script"], "server": SERVER_MESSAGES if lang == "en" else None}
    made = json.dumps(texts)
    for sign in "<>&":
        made = made.replace(sign, f"\\u{ord(sign):04x}")
    return made
