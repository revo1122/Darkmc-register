package me.revo.auth; 

import org.bukkit.Bukkit;
import org.bukkit.ChatColor;
import org.bukkit.Location;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.configuration.file.YamlConfiguration;
import org.bukkit.entity.Player;
import org.bukkit.potion.PotionEffect;
import org.bukkit.potion.PotionEffectType;
import org.bukkit.event.EventHandler;
import org.bukkit.event.EventPriority;
import org.bukkit.event.Listener;
import org.bukkit.event.block.BlockBreakEvent;
import org.bukkit.event.block.BlockPlaceEvent;
import org.bukkit.event.entity.EntityDamageByEntityEvent;
import org.bukkit.event.entity.EntityDamageEvent;
import org.bukkit.event.entity.EntityPickupItemEvent;
import org.bukkit.event.inventory.InventoryClickEvent;
import org.bukkit.event.inventory.InventoryDragEvent;
import org.bukkit.event.player.AsyncPlayerChatEvent;
import org.bukkit.event.player.PlayerCommandPreprocessEvent;
import org.bukkit.event.player.PlayerDropItemEvent;
import org.bukkit.event.player.PlayerInteractEvent;
import org.bukkit.event.player.PlayerJoinEvent;
import org.bukkit.event.player.PlayerMoveEvent;
import org.bukkit.event.player.PlayerQuitEvent;
import org.bukkit.event.player.PlayerSwapHandItemsEvent;
import org.bukkit.event.player.PlayerItemConsumeEvent;
import org.bukkit.plugin.java.JavaPlugin;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.io.File;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

public final class RevoAuth extends JavaPlugin implements Listener {
    private static final int ITERATIONS = 210_000;
    private static final int SALT_BYTES = 16;
    private static final int HASH_BITS = 256;

    private final SecureRandom random = new SecureRandom();
    private final Set<UUID> authenticated = new HashSet<>();
    private final Map<UUID, Integer> attempts = new HashMap<>();
    private final Map<UUID, Long> lockedUntil = new HashMap<>();
    private final Map<UUID, Location> lastLocations = new HashMap<>();
    private YamlConfiguration accounts;
    private File accountsFile;

    @Override
    public void onEnable() {
        saveDefaultConfig();
        accountsFile = new File(getDataFolder(), "accounts.yml");
        loadAccounts();
        getServer().getPluginManager().registerEvents(this, this);
        getLogger().info("DarkMc-Register 1.0.0 enabled | Developer: Revo");
        if (getServer().getOnlineMode()) {
            getLogger().info("online-mode=true: vanilla authentication is active; local password login is bypassed.");
        } else if (getServer().getPluginManager().getPlugin("FastLogin") == null) {
            getLogger().warning("FastLogin not found. All players will use local register/login.");
        }
    }

    @Override
    public void onDisable() {
        saveAccounts();
    }

    private void loadAccounts() {
        if (!getDataFolder().exists() && !getDataFolder().mkdirs()) {
            getLogger().warning("Could not create plugin data folder.");
        }
        if (!accountsFile.exists()) {
            try {
                if (!accountsFile.createNewFile()) getLogger().warning("Could not create accounts.yml.");
            } catch (Exception ex) {
                getLogger().severe("Could not create accounts.yml: " + ex.getMessage());
            }
        }
        accounts = YamlConfiguration.loadConfiguration(accountsFile);
    }

    private void saveAccounts() {
        try {
            accounts.save(accountsFile);
        } catch (Exception ex) {
            getLogger().severe("Could not save accounts.yml: " + ex.getMessage());
        }
    }

    private String playerKey(Player player) {
        return player.getName().toLowerCase(Locale.ROOT);
    }

    private boolean hasAccount(Player player) {
        return accounts.contains("players." + playerKey(player) + ".hash");
    }

    private String message(String path) {
        String prefix = getConfig().getString("messages.prefix", "&8[&bDarkMc&8] &r");
        String body = getConfig().getString("messages." + path, "&cMissing message: " + path);
        return ChatColor.translateAlternateColorCodes('&', prefix + body);
    }

    private void send(Player player, String path) {
        player.sendMessage(message(path));
    }

    private boolean isAuthenticated(Player player) {
        return authenticated.contains(player.getUniqueId())
                || player.hasPermission(getConfig().getString("bypass-permission", "darkmcregister.bypass"));
    }

    private boolean requireAuth(Player player) {
        if (isAuthenticated(player)) return false;
        send(player, hasAccount(player) ? "login-needed" : "register-needed");
        return true;
    }

    @EventHandler(priority = EventPriority.NORMAL)
    public void onJoin(PlayerJoinEvent event) {
        Player player = event.getPlayer();
        UUID uuid = player.getUniqueId();
        if (getServer().getOnlineMode()
                || player.hasPermission(getConfig().getString("bypass-permission", "darkmcregister.bypass"))) {
            authenticated.add(uuid);
            return;
        }

        lastLocations.put(uuid, player.getLocation().clone());
        applyLoginBlindness(player);
        send(player, "checking-account");

        // FastLogin's Bukkit API reports PREMIUM only after successful verification.
        // UNKNOWN is deliberately not treated as premium.
        Bukkit.getScheduler().runTaskLater(this, () -> {
            Player online = Bukkit.getPlayer(uuid);
            if (online == null || !online.isOnline() || isAuthenticated(online)) return;

            String status = readFastLoginStatus(uuid);
            if ("PREMIUM".equals(status)) {
                authenticated.add(uuid);
                removeLoginBlindness(online);
                send(online, "premium-login");
                return;
            }

            send(online, hasAccount(online) ? "login-needed" : "register-needed");
            int timeout = Math.max(10, getConfig().getInt("login-timeout-seconds", 60));
            Bukkit.getScheduler().runTaskLater(this, () -> {
                Player stillOnline = Bukkit.getPlayer(uuid);
                if (stillOnline != null && !isAuthenticated(stillOnline)) {
                    send(stillOnline, "timeout");
                    stillOnline.kickPlayer(message("timeout"));
                }
            }, timeout * 20L);
        }, 40L);
    }

    private String readFastLoginStatus(UUID uuid) {
        try {
            org.bukkit.plugin.Plugin plugin = Bukkit.getPluginManager().getPlugin("FastLogin");
            if (plugin == null) return "UNAVAILABLE";
            Object result = plugin.getClass().getMethod("getStatus", UUID.class).invoke(plugin, uuid);
            return result == null ? "UNKNOWN" : result.toString().toUpperCase(Locale.ROOT);
        } catch (ReflectiveOperationException | LinkageError ex) {
            getLogger().warning("Could not read FastLogin status: " + ex.getClass().getSimpleName());
            return "UNKNOWN";
        }
    }

    @EventHandler
    public void onQuit(PlayerQuitEvent event) {
        UUID id = event.getPlayer().getUniqueId();
        authenticated.remove(id);
        attempts.remove(id);
        lockedUntil.remove(id);
        lastLocations.remove(id);
    }

    @EventHandler(priority = EventPriority.HIGH, ignoreCancelled = true)
    public void onMove(PlayerMoveEvent event) {
        if (isAuthenticated(event.getPlayer()) || event.getTo() == null) return;
        if (event.getFrom().getBlockX() != event.getTo().getBlockX()
                || event.getFrom().getBlockY() != event.getTo().getBlockY()
                || event.getFrom().getBlockZ() != event.getTo().getBlockZ()) {
            Location back = lastLocations.get(event.getPlayer().getUniqueId());
            if (back != null) event.setTo(back);
        }
    }

    @EventHandler public void onBreak(BlockBreakEvent e) { if (requireAuth(e.getPlayer())) e.setCancelled(true); }
    @EventHandler public void onPlace(BlockPlaceEvent e) { if (requireAuth(e.getPlayer())) e.setCancelled(true); }
    @EventHandler public void onInteract(PlayerInteractEvent e) { if (requireAuth(e.getPlayer())) e.setCancelled(true); }
    @EventHandler public void onDrop(PlayerDropItemEvent e) { if (requireAuth(e.getPlayer())) e.setCancelled(true); }
    @EventHandler public void onPickup(EntityPickupItemEvent e) {
        if (e.getEntity() instanceof Player p && requireAuth(p)) e.setCancelled(true);
    }
    @EventHandler public void onInventoryClick(InventoryClickEvent e) {
        if (e.getWhoClicked() instanceof Player p && requireAuth(p)) e.setCancelled(true);
    }
    @EventHandler public void onInventoryDrag(InventoryDragEvent e) {
        if (e.getWhoClicked() instanceof Player p && requireAuth(p)) e.setCancelled(true);
    }
    @EventHandler public void onSwap(PlayerSwapHandItemsEvent e) { if (requireAuth(e.getPlayer())) e.setCancelled(true); }
    @EventHandler public void onConsume(PlayerItemConsumeEvent e) { if (requireAuth(e.getPlayer())) e.setCancelled(true); }
    @EventHandler public void onDamage(EntityDamageEvent e) {
        if (e.getEntity() instanceof Player p && requireAuth(p)) e.setCancelled(true);
    }
    @EventHandler public void onDamageOther(EntityDamageByEntityEvent e) {
        if (e.getDamager() instanceof Player p && requireAuth(p)) e.setCancelled(true);
    }
    @EventHandler public void onChat(AsyncPlayerChatEvent e) {
        if (!authenticated.contains(e.getPlayer().getUniqueId())
                && !e.getPlayer().hasPermission(getConfig().getString("bypass-permission", "darkmcregister.bypass"))) {
            e.setCancelled(true);
        }
    }

    @EventHandler(priority = EventPriority.HIGHEST)
    public void onCommandPreprocess(PlayerCommandPreprocessEvent e) {
        if (isAuthenticated(e.getPlayer())) return;
        String command = e.getMessage().toLowerCase(Locale.ROOT).split(" ")[0];
        if (!command.equals("/login") && !command.equals("/l")
                && !command.equals("/register") && !command.equals("/reg")) {
            e.setCancelled(true);
            send(e.getPlayer(), hasAccount(e.getPlayer()) ? "login-needed" : "register-needed");
        }
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        String name = command.getName().toLowerCase(Locale.ROOT);
        if (name.equals("darkmcregister")) return adminCommand(sender, args);
        if (!(sender instanceof Player player)) {
            sender.sendMessage("This command can only be used by a player.");
            return true;
        }

        if (name.equals("register")) {
            if (isAuthenticated(player)) { send(player, "already-authenticated"); return true; }
            if (hasAccount(player)) { send(player, "already-registered"); return true; }
            if (args.length != 2) { send(player, "usage-register"); return true; }
            if (!args[0].equals(args[1])) { send(player, "password-mismatch"); return true; }
            int min = Math.max(6, getConfig().getInt("minimum-password-length", 8));
            if (args[0].length() < min) {
                player.sendMessage(message("password-short").replace("%min%", String.valueOf(min)));
                return true;
            }
            String salt = newSalt();
            String path = "players." + playerKey(player);
            accounts.set(path + ".name", player.getName());
            accounts.set(path + ".uuid", player.getUniqueId().toString());
            accounts.set(path + ".salt", salt);
            accounts.set(path + ".hash", hash(args[0], salt));
            saveAccounts();
            authenticated.add(player.getUniqueId());
            removeLoginBlindness(player);
            send(player, "registered");
            return true;
        }

        if (name.equals("login")) {
            if (isAuthenticated(player)) { send(player, "already-authenticated"); return true; }
            if (!hasAccount(player)) { send(player, "not-registered"); return true; }
            if (args.length != 1) { send(player, "usage-login"); return true; }
            UUID id = player.getUniqueId();
            long until = lockedUntil.getOrDefault(id, 0L);
            if (System.currentTimeMillis() < until) {
                long left = Math.max(1, (until - System.currentTimeMillis() + 999) / 1000);
                player.sendMessage(message("locked").replace("%seconds%", String.valueOf(left)));
                return true;
            }
            String path = "players." + playerKey(player);
            String salt = accounts.getString(path + ".salt", "");
            String expected = accounts.getString(path + ".hash", "");
            if (constantTimeEquals(expected, hash(args[0], salt))) {
                authenticated.add(id);
                attempts.remove(id);
                lockedUntil.remove(id);
                removeLoginBlindness(player);
                send(player, "logged-in");
            } else {
                int count = attempts.merge(id, 1, Integer::sum);
                send(player, "wrong-password");
                if (count >= Math.max(1, getConfig().getInt("max-login-attempts", 5))) {
                    long seconds = Math.max(10, getConfig().getInt("lockout-seconds", 60));
                    lockedUntil.put(id, System.currentTimeMillis() + seconds * 1000L);
                    attempts.remove(id);
                }
            }
            return true;
        }

        if (name.equals("changepassword")) {
            if (requireAuth(player)) return true;
            if (args.length != 2) { send(player, "usage-change"); return true; }
            if (!hasAccount(player)) { send(player, "not-registered"); return true; }
            String path = "players." + playerKey(player);
            String salt = accounts.getString(path + ".salt", "");
            String expected = accounts.getString(path + ".hash", "");
            if (!constantTimeEquals(expected, hash(args[0], salt))) { send(player, "wrong-password"); return true; }
            int min = Math.max(6, getConfig().getInt("minimum-password-length", 8));
            if (args[1].length() < min) {
                player.sendMessage(message("password-short").replace("%min%", String.valueOf(min)));
                return true;
            }
            String newSalt = newSalt();
            accounts.set(path + ".salt", newSalt);
            accounts.set(path + ".hash", hash(args[1], newSalt));
            saveAccounts();
            send(player, "password-changed");
            return true;
        }
        return true;
    }

    private boolean adminCommand(CommandSender sender, String[] args) {
        if (!sender.hasPermission("darkmcregister.admin")) {
            sender.sendMessage(message("admin-only"));
            return true;
        }
        if (args.length == 0 || args[0].equalsIgnoreCase("help")) {
            sender.sendMessage(ChatColor.AQUA + "DarkMc-Register commands:");
            sender.sendMessage("/darkmcregister info");
            sender.sendMessage("/darkmcregister reload");
            sender.sendMessage("/darkmcregister unregister <player>");
            sender.sendMessage("/darkmcregister setpassword <player> <password>");
            return true;
        }
        switch (args[0].toLowerCase(Locale.ROOT)) {
            case "info" -> {
                int count = accounts.getConfigurationSection("players") == null ? 0
                        : accounts.getConfigurationSection("players").getKeys(false).size();
                sender.sendMessage(ChatColor.GREEN + "Registered accounts: " + count);
            }
            case "reload" -> {
                reloadConfig();
                sender.sendMessage(ChatColor.GREEN + "Config reloaded.");
            }
            case "unregister" -> {
                if (args.length != 2) { sender.sendMessage("Usage: /darkmcregister unregister <player>"); return true; }
                String target = args[1].toLowerCase(Locale.ROOT);
                if (!accounts.contains("players." + target)) { sender.sendMessage("Player account not found."); return true; }
                String uuidText = accounts.getString("players." + target + ".uuid", "");
                accounts.set("players." + target, null);
                saveAccounts();
                try {
                    Player online = Bukkit.getPlayer(UUID.fromString(uuidText));
                    if (online != null) {
                        authenticated.remove(online.getUniqueId());
                        online.kickPlayer("Your account was reset by an administrator. Rejoin to register again.");
                    }
                } catch (IllegalArgumentException ignored) { }
                sender.sendMessage(ChatColor.GREEN + "Account removed.");
            }
            case "setpassword" -> {
                if (args.length != 3) { sender.sendMessage("Usage: /darkmcregister setpassword <player> <password>"); return true; }
                String target = args[1].toLowerCase(Locale.ROOT);
                String path = "players." + target;
                if (!accounts.contains(path)) { sender.sendMessage("Player account not found."); return true; }
                int min = Math.max(6, getConfig().getInt("minimum-password-length", 8));
                if (args[2].length() < min) { sender.sendMessage("Password is too short."); return true; }
                String salt = newSalt();
                accounts.set(path + ".salt", salt);
                accounts.set(path + ".hash", hash(args[2], salt));
                saveAccounts();
                sender.sendMessage(ChatColor.GREEN + "Password reset.");
            }
            default -> sender.sendMessage("Unknown subcommand. Use /darkmcregister help");
        }
        return true;
    }

    private void applyLoginBlindness(Player player) {
        int durationSeconds = Math.max(60, getConfig().getInt("blindness-duration-seconds", 180));
        player.addPotionEffect(new PotionEffect(
                PotionEffectType.BLINDNESS,
                durationSeconds * 20,
                0,
                false,
                false,
                false
        ));
    }

    private void removeLoginBlindness(Player player) {
        player.removePotionEffect(PotionEffectType.BLINDNESS);
    }

    private String newSalt() {
        byte[] bytes = new byte[SALT_BYTES];
        random.nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }

    private String hash(String password, String saltText) {
        try {
            byte[] salt = Base64.getDecoder().decode(saltText);
            PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, ITERATIONS, HASH_BITS);
            try {
                byte[] result = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                        .generateSecret(spec).getEncoded();
                return Base64.getEncoder().encodeToString(result);
            } finally {
                spec.clearPassword();
            }
        } catch (Exception ex) {
            throw new IllegalStateException("Password hashing failed", ex);
        }
    }

    private boolean constantTimeEquals(String first, String second) {
        try {
            return MessageDigest.isEqual(Base64.getDecoder().decode(first), Base64.getDecoder().decode(second));
        } catch (IllegalArgumentException ex) {
            return false;
        }
    }
}
