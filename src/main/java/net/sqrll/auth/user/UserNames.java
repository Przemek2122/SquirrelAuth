package net.sqrll.auth.user;

import java.security.SecureRandom;
import java.text.Normalizer;
import java.util.List;
import java.util.regex.Pattern;

/** The rules of the name a user is shown by, and the random names of users who chose none. */
public final class UserNames {
    public static final int LONGEST = 50;

    // Any space, also the ones of other scripts, becomes one plain space. Not tabs and line breaks: they are refused
    private static final Pattern SPACES = Pattern.compile("\\p{Zs}+");
    // \z, not $: $ also matches before a line break at the end
    private static final Pattern SPACE_AT_AN_END = Pattern.compile("^ | \\z");
    // Letters and marks that show nothing (Hangul fillers, variation selectors): a name of them would look empty,
    // or the same as another name
    private static final String LETTER = "[\\p{L}&&[^\\x{115F}\\x{1160}\\x{3164}\\x{FFA0}]]";
    private static final String MARK = "[\\p{M}&&[^\\x{034F}\\x{17B4}\\x{17B5}\\x{180B}-\\x{180F}\\x{FE00}-\\x{FE0F}"
            + "\\x{16FE4}\\x{E0100}-\\x{E01EF}]]";
    // A mark (accent, vowel sign) only after a letter, at most 3 in a row: no tower of marks over the page
    private static final Pattern ALLOWED = Pattern.compile("(?:" + LETTER + MARK + "{0,3}|\\p{Nd}|[ .\\-'_])+");

    private static final List<String> ADJECTIVES = List.of(
            "Agile", "Amber", "Ancient", "Arctic", "Azure", "Bold", "Brave", "Breezy", "Bright", "Brisk",
            "Calm", "Careful", "Cheerful", "Clever", "Cloudy", "Cosmic", "Crimson", "Curious", "Daring", "Dawn",
            "Deep", "Eager", "Early", "Electric", "Elegant", "Emerald", "Fabled", "Fair", "Fearless", "Fierce",
            "Fluffy", "Forest", "Free", "Friendly", "Frosty", "Gentle", "Gilded", "Glad", "Golden", "Graceful",
            "Grand", "Happy", "Hidden", "Honest", "Humble", "Icy", "Jolly", "Keen", "Kind", "Lively",
            "Lucky", "Lunar", "Mellow", "Merry", "Mighty", "Misty", "Modest", "Noble", "Nimble", "Patient",
            "Peaceful", "Polar", "Proud", "Quick", "Quiet", "Radiant", "Rapid", "Rocky", "Royal", "Rustic",
            "Sandy", "Scarlet", "Serene", "Shiny", "Silent", "Silver", "Sleepy", "Smart", "Snowy", "Solar",
            "Spry", "Starry", "Steady", "Stormy", "Sunny", "Swift", "Tidy", "Tiny", "Tranquil", "Trusty",
            "Velvet", "Vivid", "Wandering", "Warm", "Wild", "Windy", "Wise", "Witty", "Young", "Zesty");

    private static final List<String> ANIMALS = List.of(
            "Albatross", "Alpaca", "Antelope", "Badger", "Beaver", "Bison", "Bobcat", "Buffalo", "Camel", "Caribou",
            "Cheetah", "Chipmunk", "Cougar", "Coyote", "Crane", "Deer", "Dolphin", "Dove", "Duck", "Eagle",
            "Elk", "Falcon", "Ferret", "Finch", "Flamingo", "Fox", "Gazelle", "Gecko", "Giraffe", "Goose",
            "Gopher", "Gull", "Hare", "Hawk", "Hedgehog", "Heron", "Ibex", "Ibis", "Jaguar", "Jay",
            "Kestrel", "Kingfisher", "Kiwi", "Koala", "Lark", "Lemur", "Leopard", "Lion", "Llama", "Lynx",
            "Magpie", "Mallard", "Marmot", "Marten", "Meerkat", "Mink", "Moose", "Narwhal", "Newt", "Ocelot",
            "Orca", "Oriole", "Osprey", "Otter", "Owl", "Panda", "Panther", "Parrot", "Pelican", "Penguin",
            "Pheasant", "Puffin", "Quail", "Rabbit", "Raccoon", "Raven", "Reindeer", "Robin", "Salmon", "Seal",
            "Sparrow", "Squirrel", "Stork", "Swallow", "Swan", "Tapir", "Tiger", "Toucan", "Trout", "Turtle",
            "Walrus", "Weasel", "Whale", "Wolf", "Wombat", "Wren", "Yak", "Zebra", "Starling", "Bear");

    private static final SecureRandom RANDOM = new SecureRandom();

    private UserNames() {
    }

    /** The form a name is checked and stored in: one space between words, none at the ends, NFC. */
    public static String normalize(String name) {
        String spaced = SPACES.matcher(Normalizer.normalize(name, Normalizer.Form.NFC)).replaceAll(" ");
        // Not strip(): it would remove a tab or line break at an end, which must be refused like one inside
        return SPACE_AT_AN_END.matcher(spaced).replaceAll("");
    }

    /** Whether a name in the form of {@link #normalize} may be a user's name. Counts characters, not UTF-16 units. */
    public static boolean isAllowed(String normalized) {
        int length = normalized.codePointCount(0, normalized.length());
        return length >= 1 && length <= LONGEST && ALLOWED.matcher(normalized).matches();
    }

    /** Such as "Swift Otter 4821"; it may repeat, as any name may. */
    public static String random() {
        return ADJECTIVES.get(RANDOM.nextInt(ADJECTIVES.size())) + " " + ANIMALS.get(RANDOM.nextInt(ANIMALS.size()))
                + " " + (1000 + RANDOM.nextInt(9000));
    }
}
