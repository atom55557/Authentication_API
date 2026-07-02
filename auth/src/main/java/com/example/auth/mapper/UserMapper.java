package com.example.auth.mapper;

import com.example.auth.dto.RegisterRequest;
import com.example.auth.entity.User;

public class UserMapper {

    public static User registerRequestToUser(RegisterRequest request){
         if(request== null){
             return null;
         }

         User user = new User();
         user.setFirstName(request.getFirstName());
         user.setLastName(request.getLastName());
         user.setEmail(request.getEmail());

         return user;
    }
}
