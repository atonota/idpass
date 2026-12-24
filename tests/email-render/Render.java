import freemarker.cache.ClassTemplateLoader;
import freemarker.cache.FileTemplateLoader;
import freemarker.cache.MultiTemplateLoader;
import freemarker.cache.TemplateLoader;
import freemarker.core.HTMLOutputFormat;
import freemarker.template.Configuration;
import freemarker.template.Template;
import freemarker.template.TemplateExceptionHandler;
import org.keycloak.email.freemarker.beans.EventBean;
import org.keycloak.events.Event;
import org.keycloak.events.EventType;
import org.keycloak.theme.beans.LinkExpirationFormatterMethod;
import org.keycloak.theme.beans.MessageFormatterMethod;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

// Renders every idpass email template with the helper classes of Keycloak 26.8.
// Used by tests/email-render.test.mjs. Arguments: theme/email folder, output folder.
// Child theme first, then the Keycloak base theme, like Keycloak theme lookup.
public class Render {
    static Properties load(Properties into, Path path) throws IOException {
        if (Files.exists(path)) try (Reader r = Files.newBufferedReader(path, StandardCharsets.UTF_8)) { into.load(r); }
        return into;
    }

    // The Keycloak base theme comes from the keycloak-themes jar on the class path.
    static Properties loadBase(Properties into, String lang) throws IOException {
        try (InputStream in = Render.class.getClassLoader().getResourceAsStream("theme/base/email/messages/messages_" + lang + ".properties")) {
            if (in != null) into.load(new InputStreamReader(in, StandardCharsets.UTF_8));
        }
        return into;
    }

    public static void main(String[] args) throws Exception {
        Path theme = Path.of(args[0]), out = Path.of(args[1]);
        Files.createDirectories(out);
        int failures = 0;
        for (String lang : List.of("tr", "en")) {
            Locale locale = Locale.forLanguageTag(lang);
            Properties msgs = new Properties();
            loadBase(msgs, "en");
            load(msgs, theme.resolve("messages/messages_en.properties"));
            if (!lang.equals("en")) {
                loadBase(msgs, lang);
                load(msgs, theme.resolve("messages/messages_" + lang + ".properties"));
            }
            for (String kind : List.of("html", "text")) {
                Configuration cfg = new Configuration(Configuration.VERSION_2_3_32);
                cfg.setDefaultEncoding("UTF-8");
                cfg.setTemplateExceptionHandler(TemplateExceptionHandler.RETHROW_HANDLER);
                cfg.setOutputFormat(HTMLOutputFormat.INSTANCE);
                cfg.setLocale(locale);
                cfg.setTemplateLoader(new MultiTemplateLoader(new TemplateLoader[]{
                    new FileTemplateLoader(theme.resolve(kind).toFile()), new ClassTemplateLoader(Render.class.getClassLoader(), "theme/base/email/" + kind)}));
                try (DirectoryStream<Path> files = Files.newDirectoryStream(theme.resolve(kind), "*.ftl")) {
                    for (Path file : files) {
                        String name = file.getFileName().toString();
                        if (name.equals("template.ftl")) continue;
                        for (Map<String, Object> model : models(name, locale, msgs)) {
                            String variant = (String) model.remove("_variant");
                            StringWriter w = new StringWriter();
                            try {
                                Template t = cfg.getTemplate(name);
                                t.process(model, w);
                                String ext = kind.equals("html") ? ".html" : ".txt";
                                Files.writeString(out.resolve(lang + "-" + name.replace(".ftl", "") + variant + ext), w.toString());
                            } catch (Exception e) {
                                failures++;
                                System.out.println("HATA " + lang + " " + kind + "/" + name + variant + ": " + e.getMessage().split("\n")[0]);
                            }
                        }
                    }
                }
            }
        }
        System.out.println(failures == 0 ? "OK" : "HATA SAYISI " + failures);
        System.exit(failures == 0 ? 0 : 1);
    }

    static List<Map<String, Object>> models(String name, Locale locale, Properties msgs) {
        Map<String, Object> m = new HashMap<>();
        m.put("_variant", "");
        m.put("realmName", "idpass");
        m.put("locale", locale);
        m.put("ltr", true);
        m.put("msg", new MessageFormatterMethod(locale, msgs));
        m.put("linkExpirationFormatter", new LinkExpirationFormatterMethod(msgs, locale));
        m.put("link", "https://pass.idpass.dev/realms/platform/login-actions/action-token?key=eyJhbGciOiJIUzUxMiJ9.ornek-anahtar-uzun-bir-deger&client_id=account-console");
        m.put("linkExpiration", 720);
        m.put("requiredActions", List.of("UPDATE_PASSWORD", "CONFIGURE_TOTP", "VERIFY_EMAIL"));
        m.put("newEmail", "yeni.adres@ornek.test");
        m.put("code", "482915");
        m.put("identityProviderDisplayName", "Google");
        m.put("identityProviderContext", Map.of("username", "ayse.yilmaz"));
        m.put("organization", Map.of("name", "Örnek Kurum"));
        m.put("credentialScopeDisplayName", "Çalışan kartı");
        m.put("user", Map.of("firstName", "Ayşe", "username", "ayse@ornek.test"));
        Event e = new Event();
        e.setTime(1798105440000L);
        e.setIpAddress("203.0.113.24");
        e.setType(EventType.LOGIN_ERROR);
        e.setDetails(new HashMap<>(Map.of("credential_type", "otp")));
        m.put("event", new EventBean(e));
        List<Map<String, Object>> list = new ArrayList<>();
        if (name.startsWith("workflow-notification")) {
            String[][] cases = {{"accountDisableNotificationSubject", "accountDisableNotificationBody", "7"},
                {"accountDeleteNotificationSubject", "accountDeleteNotificationBody", "3"},
                {"accountNotificationSubject", "accountNotificationBody", "0"},
                {"accountNotificationSubject", "customMessage", "0"}};
            for (String[] c : cases) {
                Map<String, Object> v = new HashMap<>(m);
                v.put("_variant", "-" + c[1]);
                v.put("subjectKey", c[0]);
                v.put("messageKey", c[1]);
                v.put("daysRemaining", Integer.parseInt(c[2]));
                v.put("reason", "uzun süre giriş yapılmadı");
                v.put("customMessage", "Yöneticinizin özel iletisi.");
                list.add(v);
            }
        } else if (name.startsWith("org-invite")) {
            Map<String, Object> v = new HashMap<>(m);
            v.put("_variant", "-kisisel");
            v.put("firstName", "Ayşe");
            v.put("lastName", "Yılmaz");
            list.add(v);
            list.add(m);
        } else if (name.startsWith("event-update_credential") || name.startsWith("event-remove_credential")) {
            for (String type : List.of("otp", "webauthn-passwordless", "bilinmeyen")) {
                Map<String, Object> v = new HashMap<>(m);
                Event ev = new Event();
                ev.setTime(1798105440000L);
                ev.setIpAddress("203.0.113.24");
                ev.setDetails(new HashMap<>(Map.of("credential_type", type)));
                v.put("event", new EventBean(ev));
                v.put("_variant", "-" + type);
                list.add(v);
            }
            Map<String, Object> v = new HashMap<>(m);
            Event ev = new Event();
            ev.setTime(1798105440000L);
            v.put("event", new EventBean(ev));
            v.put("_variant", "-ayrintisiz");
            list.add(v);
        } else {
            list.add(m);
        }
        return list;
    }
}
