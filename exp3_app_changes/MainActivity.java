package com.app.damnvulnerablebank;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;

import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.graphics.Color;
import android.os.Bundle;
import android.util.Log;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.Toast;

import com.android.volley.Request;
import com.android.volley.RequestQueue;
import com.android.volley.Response;
import com.android.volley.VolleyError;
import com.android.volley.toolbox.StringRequest;
import com.android.volley.toolbox.Volley;

import org.json.JSONException;
import org.json.JSONObject;

public class MainActivity extends AppCompatActivity {

    @Override
    public void onBackPressed() {
        new AlertDialog.Builder(this)
                .setTitle("Really Exit?")
                .setMessage("Are you sure you want to exit?")
                .setNegativeButton(android.R.string.no, null)
                .setPositiveButton(android.R.string.yes, new DialogInterface.OnClickListener() {

                    public void onClick(DialogInterface arg0, int arg1) {
                        MainActivity.super.onBackPressed();
                        System.exit(0);
                    }
                }).create().show();
    }


    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_FULLSCREEN,WindowManager.LayoutParams.FLAG_FULLSCREEN);
        setContentView(R.layout.activity_banklogin);

       // ===== RASP L1-L3 (shipped defenses) — gated by build flavor (Exp 3) =====
       if (BuildConfig.RASP_L1L3) {
           boolean isDebuggable = (0 != (getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE));
           FridaCheckJNI fridaCheck = new FridaCheckJNI();

           if(android.os.Debug.isDebuggerConnected()){
                Toast.makeText(getApplicationContext(), "Debug from vm",Toast.LENGTH_LONG).show();
            }

            if(EmulatorDetectortest.isEmulator()){
                Toast.makeText(getApplicationContext(), "Emulator Detected",Toast.LENGTH_LONG).show();
            }

            if(isDebuggable){
                Toast.makeText(getApplicationContext(),"Debbuger is Running", Toast.LENGTH_SHORT).show();
            }

            if(RootUtil.isDeviceRooted()) {
                Toast.makeText(getApplicationContext(), "Phone is Rooted", Toast.LENGTH_SHORT).show();
                Log.d("RASP", "L3 ROOT DETECTED -> finish");
                finish();
            }

            // Check frida
            if(fridaCheck.fridaCheck() == 1) {
                Toast.makeText(getApplicationContext(), "Frida is running", Toast.LENGTH_SHORT).show();
                Log.d("FRIDA CHECK", "FRIDA Server DETECTED");
                finish();
            } else {
                Log.d("FRIDA CHECK", "FRIDA Server NOT RUNNING");
                Toast.makeText(getApplicationContext(), "Frida is NOT running", Toast.LENGTH_SHORT).show();
            }
       } else {
            Log.d("RASP", "L1-L3 DISABLED (baseline flavor)");
       }

       // ===== RASP L4 (proposed): runtime integrity + Accessibility-service monitor =====
       if (BuildConfig.RASP_L4) {
            RaspL4.enforce(this);
       }

       // ===== RASP L5 (proposed): on-device behavioural anomaly monitor =====
       if (BuildConfig.RASP_L5) {
            RaspL5.init(this);
       }





        SharedPreferences sharedPreferences = getSharedPreferences("jwt", Context.MODE_PRIVATE);
        boolean isloggedin=sharedPreferences.getBoolean("isloggedin", false);
        if(isloggedin)
        {
            startActivity(new Intent(getApplicationContext(), Dashboard.class));
            finish();
        }

    }



    public void loginPage(View view){
        Intent intent =new Intent(getApplicationContext(), BankLogin.class);
        startActivity(intent);
    }

    public void signupPage(View view){
        Intent intent =new Intent(getApplicationContext(), RegisterBank.class);
        startActivity(intent);
    }

    public void healthCheck(View v){
        SharedPreferences pref = getApplicationContext().getSharedPreferences("apiurl", MODE_PRIVATE);
        SharedPreferences.Editor editor = pref.edit();
        EditText ed=findViewById(R.id.apiurl);
        final String api =ed.getText().toString().trim();
        editor.putString("apiurl", api);
        editor.apply();
        final View vButton = findViewById(R.id.healthc);
        final Button bButton = (Button) findViewById(R.id.healthc);
        RequestQueue queue = Volley.newRequestQueue(this);
        SharedPreferences sharedPreferences = getSharedPreferences("apiurl", Context.MODE_PRIVATE);
        final String url  = sharedPreferences.getString("apiurl",null);
        String endpoint="/api/health/check";
        String finalurl = url+endpoint;

        try {
            // {"enc_data": "<b64>"}
            JSONObject encData = new JSONObject();
            encData.put("enc_data", "GmdBWksdEwAZFAlLVEdDX1FKS0JtQU1DHggaBkNXQQFjTkdBTUMJBgMCFQUIFA5MXUFPDxUdBg4PCkNWY05HQU1DFAYaDwgDBlhTTkUSAgwfHQcJBk9rWkkTbRw=");
//            String jsonObject = encData.get("enc_data").toString();
//            String object = jsonObject.toString();
//            Log.d("DECRYPTING: ", jsonObject);
            String decryptedString = EncryptDecrypt.decrypt(encData.get("enc_data").toString());
            JSONObject decryptedResponse = new JSONObject(decryptedString);
//            String decryptedString = EncryptData.decrypt("GmdBWksdEwAZFAlLVEdDX1FKS0JtQU1DHggaBkNXQQFjTkdBTUMJBgMCFQUIFA5MXUFPDxUdBg4PCkNWY05HQU1DFAYaDwgDBlhTTkUSAgwfHQcJBk9rWkkTbRw=");
//            JSONObject decryptedResponse = new JSONObject(decryptedString);

            Log.d("DECRYPTING: ", decryptedResponse.toString());

        } catch (JSONException e) {
            e.printStackTrace();
        }
        StringRequest stringRequest = new StringRequest(Request.Method.GET, finalurl,
                new Response.Listener<String>() {
                    @Override
                    public void onResponse(String response) {
                        bButton.setText("Api is Up");
                        bButton.setTextColor(Color.GREEN);

                    }
                }, new Response.ErrorListener() {
            @Override
            public void onErrorResponse(VolleyError error) {
                bButton.setText("Api is Down");
                bButton.setTextColor(Color.RED);
            }
        });
        queue.add(stringRequest);
        queue.getCache().clear();
    }
}