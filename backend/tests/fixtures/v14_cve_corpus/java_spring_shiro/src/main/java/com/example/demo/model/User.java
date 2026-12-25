package com.example.demo.model;

@Entity
@Table(name = "sys_user")
public class User {
    private Long id;
    private String username;
    private String role;
    private Boolean isAdmin;
    private String status;
    private Long balance;

    public Long getId() { return id; }
    public String getUsername() { return username; }
    public String getRole() { return role; }
    public Boolean getIsAdmin() { return isAdmin; }
}
