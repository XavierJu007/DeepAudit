package com.example.demo.util;

import java.net.URL;
import java.net.URLConnection;

public class HttpUtils {
    public static String sendSSLPost(String url, String param) throws Exception {
        URL realUrl = new URL(url + "?" + param);
        URLConnection conn = realUrl.openConnection();
        conn.setDoOutput(true);
        return conn.getContentType();
    }
}
