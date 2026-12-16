package net.blackteam.clusterguard.control;

import java.util.regex.Pattern;

final class CommentaryHtml {
    private static final Pattern HEADING = Pattern.compile("^ {0,3}(#{1,6})\\s+(.+)$");
    private static final Pattern UNORDERED = Pattern.compile("^ {0,3}[-*+]\\s+(.+)$");
    private static final Pattern ORDERED = Pattern.compile("^ {0,3}(\\d{1,9})\\.\\s+(.+)$");
    private static final Pattern INLINE = Pattern.compile(
            "\\*\\*([^*\\n]+)\\*\\*|__([^_\\n]+)__|`([^`\\n]+)`|\\*([^*\\n]+)\\*|(?<!\\w)_([^_\\n]+)_(?!\\w)");
    private static final Pattern URL = Pattern.compile("(?i)\\b(?:https?://|www\\.)[^\\s<>\"']+");

    private CommentaryHtml() {}

    static String render(String text) {
        StringBuilder html = new StringBuilder();
        String block = "";
        for (String line : URL.matcher(text).replaceAll("[URL omitted]").split("\n", -1)) {
            var heading = HEADING.matcher(line);
            var bullet = UNORDERED.matcher(line);
            var number = ORDERED.matcher(line);
            if (line.isBlank()) {
                close(html, block);
                block = "";
            } else if (heading.matches()) {
                close(html, block);
                block = "";
                String tag = heading.group(1).length() <= 2 ? "h3" : "h4";
                html.append('<').append(tag).append(" style=\"margin:20px 0 8px;color:#0f172a;\">")
                        .append(inline(heading.group(2))).append("</").append(tag).append('>');
            } else if (bullet.matches() || number.matches()) {
                boolean ordered = number.matches();
                String next = ordered ? "ol" : "ul";
                if (!block.equals(next)) {
                    close(html, block);
                    html.append('<').append(next);
                    if (ordered) html.append(" start=\"").append(number.group(1)).append('"');
                    html.append(" style=\"padding-left:24px;line-height:1.5;\">");
                    block = next;
                }
                html.append("<li>").append(inline(ordered ? number.group(2) : bullet.group(1))).append("</li>");
            } else {
                if (!block.equals("p")) {
                    close(html, block);
                    html.append("<p style=\"line-height:1.5;overflow-wrap:anywhere;\">");
                    block = "p";
                } else {
                    html.append("<br>");
                }
                html.append(inline(line));
            }
        }
        close(html, block);
        return html.toString();
    }

    private static void close(StringBuilder html, String block) {
        if (!block.isEmpty()) html.append("</").append(block).append('>');
    }

    private static String inline(String text) {
        var matches = INLINE.matcher(text);
        StringBuilder result = new StringBuilder();
        int position = 0;
        while (matches.find()) {
            result.append(escape(text.substring(position, matches.start())));
            String tag = matches.group(1) != null || matches.group(2) != null ? "strong"
                    : matches.group(3) != null ? "code" : "em";
            String content = null;
            for (int i = 1; i <= matches.groupCount(); i++)
                if (matches.group(i) != null) { content = matches.group(i); break; }
            result.append('<').append(tag).append('>').append(escape(content))
                    .append("</").append(tag).append('>');
            position = matches.end();
        }
        return result.append(escape(text.substring(position))).toString();
    }

    private static String escape(String text) {
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
    }
}
