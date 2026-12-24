package com.atonota.idpass;

import io.vertx.core.http.HttpServerRequest;
import io.vertx.core.net.SocketAddress;
import jakarta.annotation.Priority;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.container.PreMatching;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.ext.Provider;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.logging.Logger;
import org.jboss.resteasy.reactive.server.spi.ResteasyReactiveContainerRequestContext;
import org.jboss.resteasy.reactive.server.spi.ServerHttpRequest;

/**
 * Serves the admin console and admin API only to callers on the admin networks.
 *
 * <p>The same Keycloak listener serves customers and admins. A caller whose TCP address is outside
 * IDPASS_ADMIN_NETWORKS gets 404 for every admin path. Customer paths are not touched.
 * IDPASS_ADMIN_NETWORKS is a comma separated list of CIDR ranges, for example 10.20.0.0/24.
 * Without the setting only loopback and private address ranges may reach the admin paths.
 * A broken setting closes the admin paths for everyone.
 */
@Provider
@PreMatching
@Priority(Priorities.AUTHENTICATION - 100)
public class AdminNetworkFilter implements ContainerRequestFilter {

  static final String SETTING = "IDPASS_ADMIN_NETWORKS";
  static final String DEFAULT_NETWORKS =
      "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,::1/128,fc00::/7";

  private static final Logger LOG = Logger.getLogger(AdminNetworkFilter.class.getName());
  private static final List<Network> NETWORKS = load(System.getenv(SETTING));

  @Override
  public void filter(ContainerRequestContext context) {
    if (!isAdminPath(context.getUriInfo().getPath(true))) {
      return;
    }
    if (!allowed(remoteAddress(context))) {
      context.abortWith(Response.status(Response.Status.NOT_FOUND).header("Cache-Control", "no-store").build());
    }
  }

  /** The admin console, admin API and admin console assets, after decoding and slash cleanup. */
  static boolean isAdminPath(String path) {
    if (path == null) {
      return false;
    }
    List<String> parts = new ArrayList<>();
    for (String part : path.split("/")) {
      int matrix = part.indexOf(';');
      String clean = (matrix >= 0 ? part.substring(0, matrix) : part).trim().toLowerCase(Locale.ROOT);
      if (!clean.isEmpty()) {
        parts.add(clean);
      }
    }
    if (parts.isEmpty()) {
      return false;
    }
    if (parts.get(0).equals("admin")) {
      return true;
    }
    // Theme assets live at /resources/<version>/<theme type>/...
    return parts.size() > 2 && parts.get(0).equals("resources") && parts.get(2).equals("admin");
  }

  private static String remoteAddress(ContainerRequestContext context) {
    if (!(context instanceof ResteasyReactiveContainerRequestContext reactive)) {
      return null;
    }
    // On Quarkus the request context is also the Vert.x backed server request.
    if (!(reactive.getServerRequestContext() instanceof ServerHttpRequest server)) {
      return null;
    }
    HttpServerRequest request = server.unwrap(HttpServerRequest.class);
    SocketAddress address = request == null ? null : request.remoteAddress();
    return address == null ? null : address.hostAddress();
  }

  static boolean allowed(String address) {
    if (address == null || address.isBlank() || NETWORKS.isEmpty()) {
      return false;
    }
    byte[] bytes;
    try {
      bytes = literal(address);
    } catch (IllegalArgumentException error) {
      return false;
    }
    for (Network network : NETWORKS) {
      if (network.contains(bytes)) {
        return true;
      }
    }
    return false;
  }

  static List<Network> load(String setting) {
    String value = setting == null || setting.isBlank() ? DEFAULT_NETWORKS : setting;
    List<Network> networks = new ArrayList<>();
    try {
      for (String item : value.split(",")) {
        if (!item.isBlank()) {
          networks.add(Network.parse(item.trim()));
        }
      }
    } catch (IllegalArgumentException error) {
      LOG.severe(SETTING + " is not valid. The admin paths are closed for every network.");
      return List.of();
    }
    LOG.info("Admin paths are open only for " + networks.size() + " network range(s).");
    return List.copyOf(networks);
  }

  /** Parses only IP literals, so a host name never triggers a DNS lookup. */
  static byte[] literal(String address) {
    String value = address.startsWith("[") && address.endsWith("]")
        ? address.substring(1, address.length() - 1) : address;
    int zone = value.indexOf('%');
    if (zone >= 0) {
      value = value.substring(0, zone);
    }
    boolean ipv4 = value.matches("\\d{1,3}(\\.\\d{1,3}){3}");
    boolean ipv6 = value.contains(":") && value.matches("[0-9A-Fa-f:.]+");
    if (!ipv4 && !ipv6) {
      throw new IllegalArgumentException("not an IP literal");
    }
    try {
      byte[] bytes = InetAddress.getByName(value).getAddress();
      // An IPv4 caller on a dual stack socket shows up as ::ffff:a.b.c.d.
      if (bytes.length == 16 && isMappedIpv4(bytes)) {
        return new byte[] {bytes[12], bytes[13], bytes[14], bytes[15]};
      }
      return bytes;
    } catch (java.net.UnknownHostException error) {
      throw new IllegalArgumentException("not an IP literal", error);
    }
  }

  private static boolean isMappedIpv4(byte[] bytes) {
    for (int i = 0; i < 10; i++) {
      if (bytes[i] != 0) {
        return false;
      }
    }
    return bytes[10] == (byte) 0xff && bytes[11] == (byte) 0xff;
  }

  record Network(byte[] base, int prefix) {

    static Network parse(String cidr) {
      int slash = cidr.indexOf('/');
      byte[] base = literal(slash < 0 ? cidr : cidr.substring(0, slash));
      int prefix;
      try {
        prefix = slash < 0 ? base.length * 8 : Integer.parseInt(cidr.substring(slash + 1));
      } catch (NumberFormatException error) {
        throw new IllegalArgumentException("bad prefix", error);
      }
      if (prefix < 0 || prefix > base.length * 8) {
        throw new IllegalArgumentException("bad prefix");
      }
      return new Network(base, prefix);
    }

    boolean contains(byte[] address) {
      if (address.length != base.length) {
        return false;
      }
      int full = prefix / 8;
      for (int i = 0; i < full; i++) {
        if (address[i] != base[i]) {
          return false;
        }
      }
      int rest = prefix % 8;
      if (rest == 0) {
        return true;
      }
      int mask = (0xff << (8 - rest)) & 0xff;
      return (address[full] & mask) == (base[full] & mask);
    }
  }
}
