package com.example.demo.async;

import com.example.demo.model.SysUserOnline;

public class AsyncFactory {
    private SysUserOnlineRepository onlineRepository;

    @Async
    public void recordSession(String sessionId, String internalState) {
        SysUserOnline online = new SysUserOnline();
        onlineRepository.save(online);
    }
}
