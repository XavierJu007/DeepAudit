package com.example.demo.model;

@Entity
@Table(name = "sys_user_online")
public class SysUserOnline {
    private String sessionId;
    @Column(name = "session_data")
    private String sessionData;

    public String getSessionId() { return sessionId; }
    public String getSessionData() { return sessionData; }
}
