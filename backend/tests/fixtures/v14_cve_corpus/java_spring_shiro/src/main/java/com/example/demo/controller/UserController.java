package com.example.demo.controller;

import com.example.demo.model.SysJob;
import com.example.demo.model.User;
import com.example.demo.service.JobService;
import com.example.demo.service.UserService;
import java.util.List;

@RestController
@RequestMapping("/api/users")
public class UserController {
    private UserService userService;
    private JobService jobService;
    private UserRepository userRepository;

    @GetMapping("/search")
    public List<User> search(@RequestParam("keyword") String keyword) {
        return userService.searchUsers(keyword);
    }

    @PostMapping("/update")
    public User updateUser(@RequestBody User user) {
        return userRepository.save(user);
    }

    @PostMapping("/import")
    public Object importPayload(@RequestBody String rawJson) throws Exception {
        return userService.parseLegacyPayload(rawJson, null);
    }

    @PostMapping("/jobs")
    public int createJob(@RequestBody SysJob job) {
        return jobService.addJob(job);
    }

    @PostMapping("/export")
    public void export(@RequestParam("format") String format) throws Exception {
        userService.exportReport(format);
    }
}
