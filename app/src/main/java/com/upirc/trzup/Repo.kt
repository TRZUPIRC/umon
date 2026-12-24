package com.upirc.trzup

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

data class Repo(val id: Long, val name: String, val branch: String, val target: String = "")

class RepoStore(context: Context) {
    private val prefs = context.getSharedPreferences("trzup", Context.MODE_PRIVATE)

    fun load(): List<Repo> {
        val array = JSONArray(prefs.getString("repos", "[]"))
        return List(array.length()) {
            val o = array.getJSONObject(it)
            Repo(o.optLong("id"), o.optString("name"), o.optString("branch", "main"), o.optString("target"))
        }
    }

    fun save(repos: List<Repo>) {
        val array = JSONArray()
        repos.forEach { array.put(JSONObject().put("id", it.id).put("name", it.name).put("branch", it.branch).put("target", it.target)) }
        prefs.edit().putString("repos", array.toString()).apply()
    }
}
