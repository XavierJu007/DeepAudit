package com.example.demo.service;

import com.alibaba.fastjson.JSON;
import com.example.demo.mapper.SysJobMapper;
import com.example.demo.model.User;
import java.io.ByteArrayInputStream;
import java.io.ObjectInputStream;
import java.util.List;

public class UserService {
    private SysJobMapper sysJobMapper;

    public List<User> searchUsers(String keyword) {
        return sysJobMapper.searchUsers(keyword);
    }

    public Object parseLegacyPayload(String rawJson, byte[] blob) throws Exception {
        Object parsed = JSON.parseObject(rawJson);
        if (blob != null && blob.length > 0) {
            ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(blob));
            return ois.readObject();
        }
        return parsed;
    }

    public void exportReport(String format) throws Exception {
        new ProcessBuilder("sh", "-c", "report-gen " + format).start();
    }
}
