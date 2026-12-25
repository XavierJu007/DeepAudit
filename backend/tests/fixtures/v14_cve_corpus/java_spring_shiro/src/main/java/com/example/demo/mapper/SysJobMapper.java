package com.example.demo.mapper;

import com.example.demo.model.SysJob;
import com.example.demo.model.User;
import java.util.List;

public interface SysJobMapper {
    List<User> searchUsers(String keyword);
    User findUserById(Long id);
    int insertJob(SysJob job);
    List<SysJob> selectJobList();
}
